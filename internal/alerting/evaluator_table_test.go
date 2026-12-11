// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// fakeTriggerDeps backs every trigger-kind interface TriggerDeps composes.
// Each kind's inputs default to "not firing"; a table case arms/disarms only
// the fields for the kind under test, leaving the other five kinds inert so
// AllTriggers() running them every tick doesn't add noise alerts.
type fakeTriggerDeps struct {
	mu sync.Mutex

	// cron_missed (LatePingsLister)
	lateCronMons []domain.PingMonitor

	// error_spike (ErrorCounter)
	projects   []domain.Project
	errorCount int64

	// uptime_down / tls_expiring (LastPingProbe)
	uptimeMons []domain.PingMonitor
	pingStatus string

	// backup_late (LateBackupsLister)
	lateBackups []domain.LateBackup

	// backup_shrunk (ShrunkBackupsLister)
	shrunkBackups []domain.ShrunkBackup

	// error_group_threshold (ErrorGroupRuleSource)
	groups     []domain.ErrorGroup
	groupCount int64
}

// newFakeTriggerDeps seeds the baseline "nothing is firing" state: one
// project and one uptime monitor exist (so error_spike/uptime_down/
// tls_expiring have something to evaluate against) but none of the
// threshold/status fields are armed.
func newFakeTriggerDeps() *fakeTriggerDeps {
	return &fakeTriggerDeps{
		projects:   []domain.Project{{ID: "p1", OrgID: "o1", Name: "Default"}},
		uptimeMons: []domain.PingMonitor{{ID: "m_uptime", OrgID: "o1", ProjectID: "p1", Kind: "uptime"}},
		pingStatus: "ok",
	}
}

func (d *fakeTriggerDeps) ListLatePings(_ context.Context, _ domain.OrgID, _ time.Time) ([]domain.PingMonitor, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.PingMonitor(nil), d.lateCronMons...), nil
}

func (d *fakeTriggerDeps) CountErrorsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.errorCount, nil
}

func (d *fakeTriggerDeps) CountBrowserErrorsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error) {
	return 0, nil
}

func (d *fakeTriggerDeps) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.Project(nil), d.projects...), nil
}

// RecentPings reports the monitor as having been in pingStatus for the whole
// confirmation window: this fake drives the evaluator's fire/clear cycle, not
// UptimeDown's damping rule, which TestUptimeDownRequiresThreeConsecutiveFails
// covers directly.
func (d *fakeTriggerDeps) RecentPings(_ context.Context, _ domain.OrgID, _ domain.PingMonitorID, n int) ([]domain.PingEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pingStatus == "" {
		return nil, nil
	}
	out := make([]domain.PingEvent, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, domain.PingEvent{
			Status:    d.pingStatus,
			Timestamp: time.Now().Add(-time.Duration(i) * time.Minute),
		})
	}
	return out, nil
}

func (d *fakeTriggerDeps) ListActiveMonitors(context.Context, domain.OrgID) ([]domain.PingMonitor, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.PingMonitor(nil), d.uptimeMons...), nil
}

func (d *fakeTriggerDeps) ListLateBackups(context.Context, domain.OrgID, time.Time) ([]domain.LateBackup, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.LateBackup(nil), d.lateBackups...), nil
}

func (d *fakeTriggerDeps) ListShrunkBackups(context.Context, domain.OrgID) ([]domain.ShrunkBackup, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.ShrunkBackup(nil), d.shrunkBackups...), nil
}

func (d *fakeTriggerDeps) ListGroupsWithThreshold(context.Context, domain.OrgID, time.Time) ([]domain.ErrorGroup, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]domain.ErrorGroup(nil), d.groups...), nil
}

func (d *fakeTriggerDeps) CountGroupEventsSince(context.Context, domain.OrgID, domain.ProjectID, string, time.Time) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.groupCount, nil
}

// assertOpenExactlyOnce checks dedupKey is currently open and that exactly
// wantOpenedCount FRESH OpenAlert calls (Opened==true) have been recorded for
// it so far — the thing that tells "still the same alert, just bumped" apart
// from "a brand-new alert after a resolve".
func assertOpenExactlyOnce(t *testing.T, meta *fakeAlertMeta, dedupKey string, wantOpenedCount int) {
	t.Helper()
	meta.mu.Lock()
	_, open := meta.open[dedupKey]
	n := 0
	for _, k := range meta.openedLog {
		if k == dedupKey {
			n++
		}
	}
	meta.mu.Unlock()
	if !open {
		t.Fatalf("expected %s to be open", dedupKey)
	}
	if n != wantOpenedCount {
		t.Errorf("fresh OpenAlert count for %s = %d, want %d", dedupKey, n, wantOpenedCount)
	}
}

// TestEvaluatorTriggersOpenOnceAndReopenAfterResolve is the trigger-lifecycle
// decision table: one row per trigger kind. Every row must arm -> open once,
// stay armed -> no re-open (dedup bump), disarm -> resolve "cleared",
// re-arm -> a second, fresh open.
func TestEvaluatorTriggersOpenOnceAndReopenAfterResolve(t *testing.T) {
	cases := []struct {
		name     string
		arm      func(d *fakeTriggerDeps)
		disarm   func(d *fakeTriggerDeps)
		dedupKey string
	}{
		{
			name: "late ping (cron missed)",
			arm: func(d *fakeTriggerDeps) {
				d.lateCronMons = []domain.PingMonitor{{ID: "m_cron", OrgID: "o1", ProjectID: "p1", Kind: "cron", Name: "nightly"}}
			},
			disarm:   func(d *fakeTriggerDeps) { d.lateCronMons = nil },
			dedupKey: "cron_missed:m_cron",
		},
		{
			name:     "error count over threshold",
			arm:      func(d *fakeTriggerDeps) { d.errorCount = 25 },
			disarm:   func(d *fakeTriggerDeps) { d.errorCount = 5 },
			dedupKey: "error_spike:p1",
		},
		{
			name:     "last uptime ping down",
			arm:      func(d *fakeTriggerDeps) { d.pingStatus = "fail" },
			disarm:   func(d *fakeTriggerDeps) { d.pingStatus = "ok" },
			dedupKey: "uptime_down:m_uptime",
		},
		{
			name: "late backup",
			arm: func(d *fakeTriggerDeps) {
				d.lateBackups = []domain.LateBackup{{OrgID: "o1", ProjectID: "p1", Source: "db", ExpectedEvery: 24 * time.Hour}}
			},
			disarm:   func(d *fakeTriggerDeps) { d.lateBackups = nil },
			dedupKey: "backup-late:p1:db",
		},
		{
			name: "shrunk backup",
			arm: func(d *fakeTriggerDeps) {
				d.shrunkBackups = []domain.ShrunkBackup{{OrgID: "o1", ProjectID: "p1", Source: "db", LatestBytes: 10, MedianBytes: 1000}}
			},
			disarm:   func(d *fakeTriggerDeps) { d.shrunkBackups = nil },
			dedupKey: "backup-shrunk:p1:db",
		},
		{
			name: "error group rule",
			arm: func(d *fakeTriggerDeps) {
				thr, win := 3, 5
				d.groups = []domain.ErrorGroup{{
					OrgID: "o1", ProjectID: "p1", GroupKey: "grp_x", Title: "Boom",
					AlertThreshold: &thr, AlertWindowMinutes: &win,
				}}
				d.groupCount = 3
			},
			// The rule stays armed; only the recent count drops below
			// threshold — the realistic way this condition clears (the
			// storage layer, not this trigger, drops resolved/muted groups
			// from the list entirely).
			disarm:   func(d *fakeTriggerDeps) { d.groupCount = 0 },
			dedupKey: "error_group_threshold:grp_x",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newFakeTriggerDeps()
			meta := &fakeAlertMeta{orgIDs: []domain.OrgID{"o1"}}
			deps := &TriggerDeps{
				LatePings:       d,
				ErrorCount:      d,
				LastPing:        d,
				LateBackups:     d,
				ShrunkBackups:   d,
				ErrorGroupRules: d,
			}
			e := &Evaluator{Meta: meta, Triggers: deps}
			t0 := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)

			// tick 1 armed -> exactly one OpenAlert with c.dedupKey.
			c.arm(d)
			e.Tick(context.Background(), t0)
			assertOpenExactlyOnce(t, meta, c.dedupKey, 1)

			// tick 2 armed -> still one (dedup bump, no re-open while open).
			e.Tick(context.Background(), t0.Add(time.Minute))
			assertOpenExactlyOnce(t, meta, c.dedupKey, 1)
			meta.mu.Lock()
			fired := meta.open[c.dedupKey].FiredCount
			meta.mu.Unlock()
			if fired != 1 {
				t.Errorf("FiredCount after tick 2 = %d, want 1 (bumped, not re-opened)", fired)
			}

			// disarm, tick 3 -> ResolveAlertByDedupKey called with reason "cleared".
			c.disarm(d)
			e.Tick(context.Background(), t0.Add(2*time.Minute))
			meta.mu.Lock()
			_, stillOpen := meta.open[c.dedupKey]
			resolved := append([]resolvedRow(nil), meta.resolved...)
			meta.mu.Unlock()
			if stillOpen {
				t.Errorf("%s still open after the condition cleared", c.dedupKey)
			}
			if n := len(resolved); n == 0 || resolved[n-1].dedupKey != c.dedupKey || resolved[n-1].reason != "cleared" {
				t.Fatalf("expected a cleared resolve for %s, got %+v", c.dedupKey, resolved)
			}

			// arm, tick 4 -> second, fresh OpenAlert.
			c.arm(d)
			e.Tick(context.Background(), t0.Add(3*time.Minute))
			assertOpenExactlyOnce(t, meta, c.dedupKey, 2)
		})
	}
}

// TestEvaluatorAlertPolicyFromResolvePolicyForOpen covers the positive half
// of the policy-resolution invariant: the opened alert's PolicyID is exactly
// what ResolvePolicyForOpen(orgID, projectID, routingKeyID) returned — not a
// hardcoded default — and the routing key a trigger sets (ErrorGroupThreshold
// is the one that does) reaches that call unchanged.
//
// The negative half — a context error on the lookup skips the alert rather
// than falling back to the org default — is already covered by
// TestEvaluator_ContextErrorSkipsRatherThanRoutingToDefault in
// evaluator_policy_ctx_test.go (itself a mirror of the ingest-side guard), so
// it isn't repeated here.
func TestEvaluatorAlertPolicyFromResolvePolicyForOpen(t *testing.T) {
	d := newFakeTriggerDeps()
	rk := domain.RoutingKeyID("rk_backend")
	thr, win := 3, 5
	d.groups = []domain.ErrorGroup{{
		OrgID: "o1", ProjectID: "p1", GroupKey: "grp_policy", Title: "Boom",
		AlertThreshold: &thr, AlertWindowMinutes: &win, AlertRoutingKeyID: &rk,
	}}
	d.groupCount = 3

	meta := &fakeAlertMeta{orgIDs: []domain.OrgID{"o1"}, resolvePolicyID: "ep_custom"}
	e := &Evaluator{Meta: meta, Triggers: &TriggerDeps{ErrorGroupRules: d}}
	e.Tick(context.Background(), time.Now())

	a, ok := meta.open["error_group_threshold:grp_policy"]
	if !ok {
		t.Fatalf("expected alert to open, got %+v", meta.open)
	}
	if a.PolicyID != "ep_custom" {
		t.Errorf("PolicyID = %q, want ep_custom (the value ResolvePolicyForOpen returned)", a.PolicyID)
	}
	if len(meta.resolvePolicyCalls) != 1 {
		t.Fatalf("expected 1 ResolvePolicyForOpen call, got %d: %+v", len(meta.resolvePolicyCalls), meta.resolvePolicyCalls)
	}
	call := meta.resolvePolicyCalls[0]
	if call.projectID != "p1" {
		t.Errorf("projectID passed to ResolvePolicyForOpen = %q, want p1", call.projectID)
	}
	if call.routingKey == nil || *call.routingKey != rk {
		t.Errorf("routingKey passed to ResolvePolicyForOpen = %v, want %q (propagated from the trigger firing)", call.routingKey, rk)
	}
}

// TestEvaluatorFiringsArePerProject: the store matches a dedup key within a
// project, so the evaluator keeps one firing per (project, dedup key). Two
// projects can hold an error group of the same group_key — a hash of the
// normalised event — and each project's threshold firing must reach OpenAlert
// with its own project instead of one overwriting the other.
func TestEvaluatorFiringsArePerProject(t *testing.T) {
	d := newFakeTriggerDeps()
	thr, win := 3, 5
	d.groups = []domain.ErrorGroup{
		{OrgID: "o1", ProjectID: "p1", GroupKey: "grp_same", Title: "Boom", AlertThreshold: &thr, AlertWindowMinutes: &win},
		{OrgID: "o1", ProjectID: "p2", GroupKey: "grp_same", Title: "Boom", AlertThreshold: &thr, AlertWindowMinutes: &win},
	}
	d.groupCount = 3

	meta := &fakeAlertMeta{orgIDs: []domain.OrgID{"o1"}}
	e := &Evaluator{Meta: meta, Triggers: &TriggerDeps{ErrorGroupRules: d}}
	e.Tick(context.Background(), time.Now())

	calls := map[domain.ProjectID]int{}
	for _, a := range meta.openCalls {
		if a.DedupKey == "error_group_threshold:grp_same" {
			calls[a.ProjectID]++
		}
	}
	if len(calls) != 2 || calls["p1"] != 1 || calls["p2"] != 1 {
		t.Errorf("OpenAlert calls for the shared group key, by project = %v, want one each for p1 and p2", calls)
	}
}
