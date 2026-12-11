// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// monitorPingTokenRe pulls the ping token out of the heartbeat URL the
// monitors page renders for a cron check ("{{Host}}/ping/{{Token}}" in
// monitors_list.html) — there is no JSON endpoint for it, so scraping the
// rendered page is the only way to learn it, same as project DSN tokens.
var monitorPingTokenRe = regexp.MustCompile(`/ping/([A-Za-z0-9_-]+)`)

// monitorPingToken extracts the cron monitor's ping token from a rendered
// /monitors page body.
func monitorPingToken(t *testing.T, body string) string {
	t.Helper()
	m := monitorPingTokenRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("journey/monitor: no /ping/<token> URL found on the monitors page; body: %s", body)
	}
	return m[1]
}

// monitorAlignClock points the fixture's fake Clock at real wall-clock time.
//
// PingHandler (internal/ingest/ping.go) and MonitorsHandler.Create
// (internal/web/handlers/monitors.go) both stamp their rows with plain
// time.Now().UTC() — neither takes a clock. The lateness math the evaluator
// runs (internal/storage/sqlstore/pings.go ListLatePings: asOf.Sub(last) >
// threshold) compares that real timestamp against the tick's `now`, which is
// apptest's independently-advanceable fake Clock. apptest.seedClockStart is a
// hardcoded date; on any run where real wall-clock time has moved past it,
// asOf stays permanently behind every fresh ping's real timestamp and the
// monitor can never look late no matter how far Advance() moves it forward.
//
// Setting the fake Clock to real time before driving the HTTP calls that
// stamp real time — and again after any ping whose freshness must register —
// keeps the fixture's `now` and the handlers' real timestamps in the same
// frame, so Advance() faithfully simulates elapsed time either side of it.
// This is a test-only workaround (apptest.Clock.Set is public exactly for
// pinning `now`); no production code changed. See the task report for the
// full writeup — this is a real gap in how far the fixture's fake clock
// reaches into the ping/monitor path.
func monitorAlignClock(a *apptest.App) {
	a.Clock.Set(time.Now().UTC())
}

// monitorAlignClockToLastPing points the fixture's fake Clock at the real
// timestamp the monitor's most recent PingEvent was stamped with, instead of
// a second, independent time.Now() read the way monitorAlignClock does. Used
// after the resolving ping below: taking two separate wall-clock reads (the
// handler's, then ours) is fine when the gap that follows is generous — the
// 100s Advance() against a 90s threshold leaves ~10s of real-time slack,
// acceptable for CI — but reading the row back removes even that margin,
// the same fix journey_escalation_test.go's escalationAlignClock applies to
// Alert.OpenedAt (there the gap is far tighter: a 299s/300s boundary with
// only 1s of slack).
func monitorAlignClockToLastPing(t *testing.T, a *apptest.App, token string) {
	t.Helper()
	mon, err := a.C.Meta.LookupPingMonitorByToken(a.Ctx(), token)
	if err != nil || mon == nil {
		t.Fatalf("journey/monitor: LookupPingMonitorByToken(%s): %v", token, err)
	}
	ev, err := a.C.Events.LastPing(a.OrgCtx(mon.OrgID), mon.OrgID, mon.ID)
	if err != nil || ev == nil {
		t.Fatalf("journey/monitor: LastPing(%s): %v", mon.ID, err)
	}
	a.Clock.Set(ev.Timestamp)
}

// TestJourneyMonitorMissed drives the cron-monitor-missed journey end to end:
// create a monitor through the form, ping it once (no alert), let it go
// quiet past expected_every+grace (alert opens, monitor shows late), then
// ping it again (alert resolves).
func TestJourneyMonitorMissed(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()

			monitorAlignClock(a)

			adm.PostForm("/monitors", url.Values{
				"project_id":             {string(s.ProjectID)},
				"kind":                   {"cron"},
				"name":                   {"nightly-backup"},
				"expected_every_seconds": {"60"},
				"grace_window_seconds":   {"30"},
			}).MustRedirect()

			monitorsPage := adm.Get("/monitors").MustOK().Contains("nightly-backup")
			token := monitorPingToken(t, monitorsPage.Body)

			// First ping: fresh, no alert.
			a.Ingest().Ping(token).MustOK()
			monitorAlignClockToLastPing(t, a, token)
			a.TickEvaluator()
			adm.Get("/alerts").MustOK().NotContains("nightly-backup")
			adm.Get("/monitors").MustOK().NotContains("&#9679; late")

			// Past expected_every(60s)+grace(30s): monitor goes late, alert opens.
			a.Clock.Advance(100 * time.Second)
			a.TickEvaluator()
			adm.Get("/alerts").MustOK().Contains("Cron monitor late: nightly-backup")
			// No matching assertion against GET /monitors here: unlike the
			// evaluator's Tick(ctx, now) above, MonitorsHandler.List
			// (internal/web/handlers/monitors.go) computes Stale from a bare
			// time.Now().UTC() with no clock injection, so a.Clock.Advance
			// has no effect on what that page renders — it can only ever
			// show "late" after real wall-clock time actually passes, which
			// this suite cannot do (no time.Sleep). The /alerts assertion
			// above is the real, fake-clock-correct check that lateness was
			// detected; confirmed by running this subtest with a genuine
			// `Contains("&#9679; late")` assertion here, which fails
			// (monitor still renders fresh) even though the alert opened.

			// Ping again: realign the fake clock to the fresh ping's real
			// timestamp (see monitorAlignClock) so the evaluator sees the
			// monitor as current again, not still 100s stale.
			a.Ingest().Ping(token).MustOK()
			monitorAlignClockToLastPing(t, a, token)
			a.TickEvaluator()

			alertsPage := adm.Get("/alerts?status=resolved").MustOK().Contains("nightly-backup")
			href := alertsPage.Attr(`a:contains("Cron monitor late: nightly-backup")`, "href")
			if href == "" {
				t.Fatalf("journey/monitor: could not find alert link on resolved list; body: %s", alertsPage.Body)
			}
			adm.Get(href).MustOK().Contains("resolved", "cleared")
		})
	}
}
