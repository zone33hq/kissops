// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// --- stubs for the small store surface the triggers need ---

type stubLatePings struct{ mons []domain.PingMonitor }

func (s *stubLatePings) ListLatePings(_ context.Context, _ domain.OrgID, _ time.Time) ([]domain.PingMonitor, error) {
	return s.mons, nil
}

type stubErrorCount struct {
	n       int64
	browser int64
}

func (s *stubErrorCount) CountErrorsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error) {
	return s.n, nil
}

func (s *stubErrorCount) CountBrowserErrorsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error) {
	return s.browser, nil
}

func (s *stubErrorCount) ListProjects(_ context.Context, _ domain.OrgID) ([]domain.Project, error) {
	return []domain.Project{{ID: "p1", OrgID: "o1", Name: "Default"}}, nil
}

// stubLastPing backs UptimeDown/TLSExpiring tests. mon, when its ID is set,
// is the one monitor ListActiveMonitors reports — lets a test drive a
// non-uptime kind (see TestUptimeDownSummary_UsesDetailAndTarget); left
// zero, it defaults to the plain uptime fixture every existing test expects.
// status is the newest probe result; statuses, when set, is the whole
// newest-first window UptimeDown's confirmation rule reads.
type stubLastPing struct {
	status   string
	statuses []string
	detail   string
	mon      domain.PingMonitor
}

func (s *stubLastPing) RecentPings(_ context.Context, _ domain.OrgID, _ domain.PingMonitorID, n int) ([]domain.PingEvent, error) {
	seq := s.statuses
	if seq == nil {
		if s.status == "" {
			return nil, nil
		}
		// A bare status stands for a monitor that has been in that state for a
		// while, which is what every pre-damping test meant by it.
		seq = []string{s.status, s.status, s.status}
	}
	var out []domain.PingEvent
	for i, st := range seq {
		if i == n {
			break
		}
		out = append(out, domain.PingEvent{
			Status: st, Detail: s.detail,
			Timestamp: time.Now().Add(-time.Duration(i) * time.Minute),
		})
	}
	return out, nil
}

func (s *stubLastPing) ListActiveMonitors(_ context.Context, _ domain.OrgID) ([]domain.PingMonitor, error) {
	m := s.mon
	if m.ID == "" {
		m = domain.PingMonitor{ID: "m1", OrgID: "o1", Kind: "uptime"}
	}
	return []domain.PingMonitor{m}, nil
}

// --- tests ---

func TestCronMissedFiresAndClears(t *testing.T) {
	d := &TriggerDeps{
		LatePings: &stubLatePings{mons: []domain.PingMonitor{
			{ID: "m1", OrgID: "o1", ProjectID: "p1", Name: "nightly", Kind: "cron"},
		}},
	}
	res := CronMissed(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || res[0].DedupKey != "cron_missed:m1" {
		t.Fatalf("expected one firing: %+v", res)
	}

	d.LatePings = &stubLatePings{mons: nil}
	res = CronMissed(context.Background(), d, "o1", time.Now())
	if len(res) != 0 {
		t.Fatalf("expected clear: %+v", res)
	}
}

func TestErrorSpikeFires(t *testing.T) {
	d := &TriggerDeps{
		ErrorCount: &stubErrorCount{n: 25},
	}
	res := ErrorSpike(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || res[0].DedupKey != "error_spike:p1" {
		t.Fatalf("expected spike firing: %+v", res)
	}
}

func TestErrorSpikeBelowThresholdClears(t *testing.T) {
	d := &TriggerDeps{
		ErrorCount: &stubErrorCount{n: 5},
	}
	res := ErrorSpike(context.Background(), d, "o1", time.Now())
	if len(res) != 0 {
		t.Fatalf("expected no firing: %+v", res)
	}
}

func TestErrorSpikeSummaryNamesBrowserEvents(t *testing.T) {
	d := &TriggerDeps{
		ErrorCount: &stubErrorCount{n: 25, browser: 7},
	}
	res := ErrorSpike(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || !strings.Contains(res[0].Summary, "7 of them from browsers") {
		t.Fatalf("expected browser count in summary: %+v", res)
	}

	d = &TriggerDeps{
		ErrorCount: &stubErrorCount{n: 25, browser: 0},
	}
	res = ErrorSpike(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || strings.Contains(res[0].Summary, "from browsers") {
		t.Fatalf("expected no browser mention: %+v", res)
	}
}

func TestUptimeDownFires(t *testing.T) {
	d := &TriggerDeps{
		LastPing: &stubLastPing{status: "fail"},
	}
	res := UptimeDown(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || res[0].DedupKey != "uptime_down:m1" {
		t.Fatalf("expected uptime firing: %+v", res)
	}
}

func TestUptimeDownClearsOnOk(t *testing.T) {
	d := &TriggerDeps{
		LastPing: &stubLastPing{status: "ok"},
	}
	res := UptimeDown(context.Background(), d, "o1", time.Now())
	if len(res) != 0 {
		t.Fatalf("expected clear: %+v", res)
	}
}

// TestUptimeDownSummary_UsesDetailAndTarget covers item 2 of the final
// review: the alert summary must name the failing kind's own Target (the
// host:port for tcp, not m.URL, which is empty for every generic kind) and
// the last ping's Detail (the reason a generic kind's Probe actually wrote),
// falling back to the original HTTP-shaped sentence only when Detail is
// empty — a ping recorded before that column existed.
func TestUptimeDownSummary_UsesDetailAndTarget(t *testing.T) {
	t.Run("tcp monitor: detail is the reason, host is the subject", func(t *testing.T) {
		d := &TriggerDeps{
			LastPing: &stubLastPing{status: "fail", detail: "connection refused",
				mon: domain.PingMonitor{ID: "m1", OrgID: "o1", Kind: "tcp",
					Config: map[string]string{"host": "db.internal:5432"}}},
		}
		res := UptimeDown(context.Background(), d, "o1", time.Now())
		if len(res) != 1 {
			t.Fatalf("expected one firing: %+v", res)
		}
		if !strings.Contains(res[0].Summary, "db.internal:5432") || !strings.Contains(res[0].Summary, "connection refused") {
			t.Errorf("summary = %q, want it to name the host and the detail", res[0].Summary)
		}
	})

	t.Run("uptime monitor with empty detail keeps the HTTP sentence", func(t *testing.T) {
		d := &TriggerDeps{
			LastPing: &stubLastPing{status: "fail",
				mon: domain.PingMonitor{ID: "m1", OrgID: "o1", Kind: "uptime", URL: "https://x.example.com"}},
		}
		res := UptimeDown(context.Background(), d, "o1", time.Now())
		if len(res) != 1 {
			t.Fatalf("expected one firing: %+v", res)
		}
		want := "HTTP probe of https://x.example.com returned status fail."
		if res[0].Summary != want {
			t.Errorf("summary = %q, want %q", res[0].Summary, want)
		}
	})
}

// stubGroupRules backs ErrorGroupThreshold tests. groups is what we report as
// "armed and not currently muffled" (the storage layer already filters
// resolved/muted/snoozed); count is the recent-event count for ALL groups —
// simplification fine for these table cases.
type stubGroupRules struct {
	groups []domain.ErrorGroup
	count  int64
}

func (s *stubGroupRules) ListGroupsWithThreshold(_ context.Context, _ domain.OrgID, _ time.Time) ([]domain.ErrorGroup, error) {
	return s.groups, nil
}
func (s *stubGroupRules) CountGroupEventsSince(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ string, _ time.Time) (int64, error) {
	return s.count, nil
}

func TestErrorGroupThreshold(t *testing.T) {
	thr3 := 3
	win5 := 5
	rk := domain.RoutingKeyID("rk_backend")
	armed := domain.ErrorGroup{
		OrgID: "o1", ProjectID: "p1", GroupKey: "abc", Title: "DatabaseConnectionLost",
		Status: "open", AlertThreshold: &thr3, AlertWindowMinutes: &win5, AlertRoutingKeyID: &rk,
	}

	t.Run("fires when count meets threshold", func(t *testing.T) {
		d := &TriggerDeps{ErrorGroupRules: &stubGroupRules{groups: []domain.ErrorGroup{armed}, count: 3}}
		res := ErrorGroupThreshold(context.Background(), d, "o1", time.Now())
		if len(res) != 1 {
			t.Fatalf("expected 1 firing, got %d", len(res))
		}
		if res[0].DedupKey != "error_group_threshold:abc" {
			t.Errorf("dedup_key: %s", res[0].DedupKey)
		}
		if res[0].RoutingKey == nil || *res[0].RoutingKey != rk {
			t.Errorf("routing key not propagated: %+v", res[0].RoutingKey)
		}
	})

	t.Run("does not fire below threshold", func(t *testing.T) {
		d := &TriggerDeps{ErrorGroupRules: &stubGroupRules{groups: []domain.ErrorGroup{armed}, count: 2}}
		if res := ErrorGroupThreshold(context.Background(), d, "o1", time.Now()); len(res) != 0 {
			t.Fatalf("expected no firing, got %+v", res)
		}
	})

	t.Run("no-op when dep nil", func(t *testing.T) {
		d := &TriggerDeps{}
		if res := ErrorGroupThreshold(context.Background(), d, "o1", time.Now()); res != nil {
			t.Fatalf("expected nil, got %+v", res)
		}
	})

	t.Run("empty rule list = no firing", func(t *testing.T) {
		d := &TriggerDeps{ErrorGroupRules: &stubGroupRules{groups: nil, count: 9999}}
		if res := ErrorGroupThreshold(context.Background(), d, "o1", time.Now()); len(res) != 0 {
			t.Fatalf("expected no firing, got %+v", res)
		}
	})
}

type stubArchiveHealth struct {
	rows []domain.ArchiveHealth
	err  error
}

func (s stubArchiveHealth) ListArchiveHealth(context.Context, domain.OrgID) ([]domain.ArchiveHealth, error) {
	return s.rows, s.err
}

func TestArchiveStalled(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-7 * time.Hour)
	recent := now.Add(-time.Hour)
	d := &TriggerDeps{ArchiveHealth: stubArchiveHealth{rows: []domain.ArchiveHealth{
		{OrgID: "o1", ProjectID: "", Source: "org", ConsecutiveFailures: 3, LastSuccessAt: &old, LastError: "403 AccessDenied", BehindSince: &old},
		{OrgID: "o1", ProjectID: "p2", Source: "project", ConsecutiveFailures: 1, LastSuccessAt: &recent},
		{OrgID: "o1", ProjectID: "p3", Source: "project", ConsecutiveFailures: 0, LostHours: 4},
	}}}
	res := ArchiveStalled(context.Background(), d, "o1", now)
	if len(res) != 2 {
		t.Fatalf("want stalled + lost, got %+v", res)
	}
	if res[0].DedupKey != "archive_stalled:o1:" || res[0].Severity != domain.SeverityWarning || res[0].TriggerKind != "archive_stalled" {
		t.Fatalf("stalled: %+v", res[0])
	}
	if res[1].DedupKey != "archive_lost:o1:p3" || res[1].Severity != domain.SeverityError || res[1].TriggerKind != "archive_lost" {
		t.Fatalf("lost: %+v", res[1])
	}
}

func TestArchiveStalled_NilDepsIsQuiet(t *testing.T) {
	if res := ArchiveStalled(context.Background(), &TriggerDeps{}, "o1", time.Now()); len(res) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestArchiveStalled_ByAgeWithoutErrors(t *testing.T) {
	now := time.Now().UTC()
	behind := now.Add(-7 * time.Hour)
	d := &TriggerDeps{ArchiveHealth: stubArchiveHealth{rows: []domain.ArchiveHealth{
		{OrgID: "o1", Source: "env", ConsecutiveFailures: 0, BehindSince: &behind},
	}}}
	res := ArchiveStalled(context.Background(), d, "o1", now)
	if len(res) != 1 || res[0].TriggerKind != "archive_stalled" || !strings.Contains(res[0].Summary, "archive worker") {
		t.Fatalf("a dead worker must page by age alone: %+v", res)
	}
}

func TestArchiveStalled_HealthErrorPagesUnknown(t *testing.T) {
	d := &TriggerDeps{ArchiveHealth: stubArchiveHealth{err: errors.New("statement timeout")}}
	res := ArchiveStalled(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || res[0].TriggerKind != "archive_health_unknown" || res[0].DedupKey != "archive_health_unknown:o1" ||
		res[0].Severity != domain.SeverityWarning || !strings.Contains(res[0].Summary, "statement timeout") {
		t.Fatalf("health error must page as unknown: %+v", res)
	}
}

// TestArchiveStalled_AgeStalledRowSurvivesGaugeError: finding 2 keeps the
// previous good BehindSince in a row returned alongside a gauge error
// (HealthView.cachedBehind). This verifies the trigger needs no change to
// benefit: a row that is already stalled by age must still page
// archive_stalled, on top of the archive_health_unknown the error itself
// pages — an auto-resolve-then-reopen flap would otherwise follow the
// gauge's own hiccups rather than the archive's real state.
func TestArchiveStalled_AgeStalledRowSurvivesGaugeError(t *testing.T) {
	now := time.Now().UTC()
	behind := now.Add(-7 * time.Hour)
	d := &TriggerDeps{ArchiveHealth: stubArchiveHealth{
		err:  errors.New("statement timeout"),
		rows: []domain.ArchiveHealth{{OrgID: "o1", Source: "env", ConsecutiveFailures: 0, BehindSince: &behind}},
	}}
	res := ArchiveStalled(context.Background(), d, "o1", now)
	if len(res) != 2 {
		t.Fatalf("want unknown + stalled, got %+v", res)
	}
	if res[0].TriggerKind != "archive_health_unknown" || res[0].DedupKey != "archive_health_unknown:o1" {
		t.Fatalf("unknown: %+v", res[0])
	}
	if res[1].TriggerKind != "archive_stalled" || !strings.Contains(res[1].Summary, "archive worker") {
		t.Fatalf("an age-stalled row must stay stalled across the gauge error: %+v", res[1])
	}
}

// TestArchiveStalled_HealthErrorStillEvaluatesRows: a gauge error does not
// discard the destination rows that were read fine (ListArchiveHealth's
// partial-result contract) — an open archive_stalled/archive_lost alert
// must not be auto-resolved by the evaluator just because the gauge failed.
func TestArchiveStalled_HealthErrorStillEvaluatesRows(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-7 * time.Hour)
	d := &TriggerDeps{ArchiveHealth: stubArchiveHealth{
		err: errors.New("statement timeout"),
		rows: []domain.ArchiveHealth{
			{OrgID: "o1", ProjectID: "", Source: "org", ConsecutiveFailures: 3, LastSuccessAt: &old, LastError: "403 AccessDenied"},
			{OrgID: "o1", ProjectID: "p3", Source: "project", LostHours: 4},
		},
	}}
	res := ArchiveStalled(context.Background(), d, "o1", now)
	if len(res) != 3 {
		t.Fatalf("want unknown + stalled + lost, got %+v", res)
	}
	if res[0].TriggerKind != "archive_health_unknown" || res[0].DedupKey != "archive_health_unknown:o1" {
		t.Fatalf("unknown: %+v", res[0])
	}
	if res[1].TriggerKind != "archive_stalled" || res[1].DedupKey != "archive_stalled:o1:" {
		t.Fatalf("stalled: %+v", res[1])
	}
	if res[2].TriggerKind != "archive_lost" || res[2].DedupKey != "archive_lost:o1:p3" {
		t.Fatalf("lost: %+v", res[2])
	}
}

type stubExposed struct{ toks []domain.IngestToken }

func (s *stubExposed) ListMisusedIngestTokens(context.Context, domain.OrgID) ([]domain.IngestToken, error) {
	return s.toks, nil
}
func (s *stubExposed) GetProject(_ context.Context, _ domain.OrgID, id domain.ProjectID) (*domain.Project, error) {
	return &domain.Project{ID: id, Name: "Shop"}, nil
}

func TestDSNExposedFiresAndClears(t *testing.T) {
	at := time.Date(2026, 9, 13, 12, 41, 0, 0, time.UTC)
	d := &TriggerDeps{ExposedTokens: &stubExposed{toks: []domain.IngestToken{
		{ID: "tok_1", ProjectID: "p1", BrowserMisuseAt: &at, BrowserMisuseOrigin: "https://shop.example"},
	}}}
	res := DSNExposed(context.Background(), d, "o1", time.Now())
	if len(res) != 1 || res[0].DedupKey != "dsn_exposed:tok_1" || res[0].Severity != domain.SeverityWarning || res[0].ProjectID != "p1" {
		t.Fatalf("expected one warning firing: %+v", res)
	}
	if !strings.Contains(res[0].Title, "Shop") || !strings.Contains(res[0].Summary, "https://shop.example") || !strings.Contains(res[0].Summary, "Rotate") {
		t.Fatalf("title/summary must name the project, the origin and the fix: %+v", res[0])
	}
	d.ExposedTokens = &stubExposed{}
	if res := DSNExposed(context.Background(), d, "o1", time.Now()); len(res) != 0 {
		t.Fatalf("expected clear after rotation: %+v", res)
	}
	if res := DSNExposed(context.Background(), &TriggerDeps{}, "o1", time.Now()); res != nil {
		t.Fatalf("nil dep must be a no-op: %+v", res)
	}
}

// UptimeDown damps flapping: the pager needs three consecutive failures (~3
// minutes at the 60s probe cadence) before it wakes anyone. The SLA figure is
// deliberately NOT damped — it counts every failed sample — so the two numbers
// answer different questions, and this test pins the alerting half.
func TestUptimeDownRequiresThreeConsecutiveFails(t *testing.T) {
	cases := []struct {
		name     string
		statuses []string // newest first
		wantFire bool
	}{
		{"one fail is a blip", []string{"fail", "ok", "ok"}, false},
		{"two fails still unconfirmed", []string{"fail", "fail", "ok"}, false},
		{"three fails fire", []string{"fail", "fail", "fail"}, true},
		{"recovered newest ok", []string{"ok", "fail", "fail"}, false},
		{"four fails still fire", []string{"fail", "fail", "fail", "fail"}, true},
		{"only two samples ever", []string{"fail", "fail"}, false},
		{"no samples at all", []string{}, false},
		{"start is not a fail", []string{"fail", "fail", "start"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &TriggerDeps{LastPing: &stubLastPing{statuses: tc.statuses}}
			res := UptimeDown(context.Background(), d, "o1", time.Now())
			if got := len(res) == 1; got != tc.wantFire {
				t.Errorf("fired = %v, want %v (statuses %v)", got, tc.wantFire, tc.statuses)
			}
		})
	}
}

// An unmeasurable monitor must never page a customer: "our probe is broken" is
// an operator's problem, and three consecutive non-verdicts are not evidence
// that anything is down.
func TestUptimeDownNeverFiresOnUnknownSamples(t *testing.T) {
	for _, statuses := range [][]string{
		{"unknown", "unknown", "unknown"},
		{"unknown", "fail", "fail"},
		{"fail", "unknown", "fail"},
		{"fail", "fail", "unknown"},
	} {
		d := &TriggerDeps{LastPing: &stubLastPing{statuses: statuses}}
		if res := UptimeDown(context.Background(), d, "o1", time.Now()); len(res) != 0 {
			t.Errorf("statuses %v fired %d alerts, want 0", statuses, len(res))
		}
	}
}
