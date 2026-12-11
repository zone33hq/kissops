// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/support/selfstat"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support"
)

func TestInstanceShowsTheBuildTriple(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{Version: "1.4.0", Commit: "a1b2c3d", BuildTime: "2026-09-12T10:00:00Z"}, testTemplates(t))

	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))

	body := rec.Body.String()
	for _, want := range []string{"1.4.0", "a1b2c3d", "2026-09-12T10:00:00Z", "KissOPS"} {
		if !strings.Contains(body, want) {
			t.Fatalf("instance page missing %q; body:\n%s", want, body)
		}
	}
}

// TestInstanceHidesSendButtonWithNoIntakeConfigured is the default-off half of
// the false-signal guard: with no WithSupportSend call (the zero value), the
// page must not offer a button that cannot work.
func TestInstanceHidesSendButtonWithNoIntakeConfigured(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{Version: "1.4.0"}, testTemplates(t))

	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))

	body := rec.Body.String()
	if strings.Contains(body, "support-bundle/send") {
		t.Fatalf("the Send button rendered with no intake configured; body:\n%s", body)
	}
}

// TestInstanceShowsSendButtonWhenIntakeConfigured is the other half: once the
// caller opts in, the button must actually be there.
func TestInstanceShowsSendButtonWhenIntakeConfigured(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{Version: "1.4.0"}, testTemplates(t)).WithSupportSend(true)

	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "support-bundle/send") {
		t.Fatalf("the Send button did not render with an intake configured; body:\n%s", body)
	}
}

func showInstance(t *testing.T, h *InstanceHandler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("Show = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

func TestInstanceRendersEachFindingWithItsStatus(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{Version: "1.4.0"}, testTemplates(t)).WithHealth(
		func(context.Context) (support.Report, error) {
			return support.Report{Findings: []support.Finding{
				{Rule: "migration_gap", Status: support.StatusOK},
				{Rule: "prune_stall", Status: support.StatusFail, Detail: "last prune 3d ago", Remedy: "check retention worker"},
				{Rule: "clock_skew", Status: support.StatusWarn, Detail: "skew 4s"},
			}}, nil
		})
	body := showInstance(t, h)
	for _, want := range []string{
		`data-rule="migration_gap" data-status="ok"`,
		`data-rule="prune_stall" data-status="fail"`,
		`data-rule="clock_skew" data-status="warn"`,
		"last prune 3d ago", "check retention worker",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("health panel missing %q", want)
		}
	}
}

// I11: a rule that did not run must never read as healthy.
func TestInstanceRendersUnknownAsNotEvaluated(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithHealth(
		func(context.Context) (support.Report, error) {
			return support.Report{Findings: []support.Finding{
				{Rule: "volume_perms", Status: support.StatusUnknown, Detail: "not collected on postgres"},
			}}, nil
		})
	body := showInstance(t, h)
	i := strings.Index(body, `data-rule="volume_perms"`)
	if i < 0 {
		t.Fatal("unknown finding not rendered")
	}
	row := body[i:min(len(body), i+600)]
	if !strings.Contains(row, "Not evaluated") {
		t.Errorf("unknown finding row lacks 'Not evaluated':\n%s", row)
	}
	if strings.Contains(row, ">OK<") {
		t.Errorf("unknown finding rendered as OK:\n%s", row)
	}
}

// A failed diagnosis is still a 200 page with the bundle buttons, and never
// quotes the error (it can name a database path).
func TestInstanceHealthErrorRendersMessageNotError(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithHealth(
		func(context.Context) (support.Report, error) {
			return support.Report{}, errors.New("open /data/secret-path.db: locked")
		})
	body := showInstance(t, h)
	if strings.Contains(body, "secret-path") {
		t.Error("health error text leaked into the page")
	}
	if !strings.Contains(body, "data-health-error") {
		t.Error("no health error message rendered")
	}
	if !strings.Contains(body, `href="/settings/support-bundle"`) {
		t.Error("bundle download missing when diagnosis failed — it is the fallback")
	}
}

func TestInstanceHealthTimeoutSaysTimedOut(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithHealth(
		func(context.Context) (support.Report, error) {
			return support.Report{}, context.DeadlineExceeded
		})
	if body := showInstance(t, h); !strings.Contains(body, "timed out") {
		t.Error("a deadline error should say the diagnosis timed out")
	}
}

func eventsFixture(context.Context, string) ([]domain.InstanceEvent, error) {
	at := time.Date(2026, 10, 6, 11, 0, 0, 0, time.UTC)
	return []domain.InstanceEvent{
		{Level: "ERROR", Site: "pruner.go:99", Msg: "retention: prune org failed", At: at, LastAt: at.Add(time.Minute), Repeats: 12, Attrs: map[string]string{"org": "org_a"}},
		{Level: "WARN", Site: "sms_ovh.go:74", Msg: "notifiers: OVH SMS disabled (missing creds)", At: at, LastAt: at, Repeats: 1},
	}, nil
}

func TestInstanceShowsRecentErrors(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithEvents(eventsFixture, func() int64 { return 3 })
	body := showInstance(t, h)
	for _, want := range []string{"retention: prune org failed", "pruner.go:99", "×12", "org_a", "notifiers: OVH SMS disabled", "3 dropped"} {
		if !strings.Contains(body, want) {
			t.Errorf("recent errors missing %q", want)
		}
	}
}

func TestInstanceLevelFilterPassesThrough(t *testing.T) {
	var asked string
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithEvents(func(_ context.Context, level string) ([]domain.InstanceEvent, error) {
		asked = level
		return nil, nil
	}, func() int64 { return 0 })
	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance?level=error", nil))
	if asked != "ERROR" {
		t.Fatalf("level asked = %q, want ERROR", asked)
	}
	h.Show(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/settings/instance?level=<script>", nil))
	if asked != "" {
		t.Fatalf("an unknown level must mean all levels, got %q", asked)
	}
}

func TestInstanceSetsSeenCookie(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithEvents(eventsFixture, func() int64 { return 0 })
	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))
	var c *http.Cookie
	for _, k := range rec.Result().Cookies() {
		if k.Name == InstanceSeenCookie {
			c = k
		}
	}
	if c == nil || !c.HttpOnly || c.Path != "/" {
		t.Fatalf("seen cookie = %+v, want HttpOnly with Path=/", c)
	}
	if _, err := strconv.ParseInt(c.Value, 10, 64); err != nil {
		t.Fatalf("cookie value %q is not unix seconds", c.Value)
	}
}

func TestInstanceWithoutEventsHidesSection(t *testing.T) {
	body := showInstance(t, NewInstanceHandler(BuildInfo{}, testTemplates(t)))
	if strings.Contains(body, "data-recent-errors") {
		t.Fatal("recent errors rendered with no events source")
	}
}

func TestInstanceShowsSelfReportStats(t *testing.T) {
	h := NewInstanceHandler(BuildInfo{}, testTemplates(t)).
		WithEvents(eventsFixture, func() int64 { return 0 }).
		WithSelfReport(func() (int64, int64) { return 7, 2 })
	body := showInstance(t, h)
	if !strings.Contains(body, "7 sent") || !strings.Contains(body, "2 dropped") || !strings.Contains(body, "data-self-report") {
		t.Fatal("self-report stats missing")
	}
}

func TestInstanceHidesSelfReportWhenOff(t *testing.T) {
	body := showInstance(t, NewInstanceHandler(BuildInfo{}, testTemplates(t)).WithEvents(eventsFixture, func() int64 { return 0 }))
	if strings.Contains(body, "data-self-report") {
		t.Fatal("self-report line shown with no DSN configured")
	}
}

func TestInstanceDatabasePanel(t *testing.T) {
	prof := &domain.StorageProfile{
		Engine: "postgres", CapturedAt: time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC),
		TotalBytes: 3 << 30, ReclaimableBytes: 300 << 20,
		Tables: []domain.TableProfile{{Table: "logs", RowCount: 2_000_000, DataBytes: 2 << 30, IndexBytes: 512 << 20}},
	}
	beats := func() []selfstat.BeatRecord {
		return []selfstat.BeatRecord{
			{Name: "backup", At: time.Date(2026, 10, 8, 3, 10, 0, 0, time.UTC)},
			{Name: "evaluator", At: time.Now()}, // not maintenance: not listed
			{Name: "pruner", At: time.Date(2026, 10, 8, 4, 0, 0, 0, time.UTC), ErrType: "*errors.errorString"},
		}
	}
	h := NewInstanceHandler(BuildInfo{Version: "1.4.0"}, testTemplates(t)).WithDatabase(
		func(context.Context) (*domain.StorageProfile, error) { return prof, nil }, beats)
	rec := httptest.NewRecorder()
	h.Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))
	body := rec.Body.String()
	for _, want := range []string{"data-database", ">logs<", "dead rows vacuum will reuse", "Backup 2026-10-08 03:10 UTC", "Retention and compaction 2026-10-08 04:00 UTC", "(failed)"} {
		if !strings.Contains(body, want) {
			t.Errorf("Database panel missing %q", want)
		}
	}
	if strings.Contains(body, "evaluator") {
		t.Error("a non-maintenance heartbeat is listed")
	}

	// Off unless wired: an engine with no profiler shows no panel.
	rec = httptest.NewRecorder()
	NewInstanceHandler(BuildInfo{Version: "1.4.0"}, testTemplates(t)).Show(rec, httptest.NewRequest(http.MethodGet, "/settings/instance", nil))
	if strings.Contains(rec.Body.String(), "data-database") {
		t.Error("Database panel rendered without WithDatabase")
	}
}
