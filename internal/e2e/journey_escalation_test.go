// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// escalationRoutingKeyTokenRe matches a routing-key token rendered on the
// project detail page's "Alert routing keys" table. Routing keys are
// HTML-only (no JSON read path), so — like DSN tokens — the only way to
// learn one is to create it through the form and scrape the rendered page.
var escalationRoutingKeyTokenRe = regexp.MustCompile(`rk_[A-Za-z0-9_-]+`)

// escalationRoutingKeyToken creates a routing key for projectID through the
// project detail page's form (as adm) and scrapes its token back out of the
// same page.
func escalationRoutingKeyToken(t *testing.T, adm *apptest.Session, projectID domain.ProjectID) string {
	t.Helper()
	adm.PostForm("/projects/"+string(projectID)+"/routing-keys", url.Values{"name": {"e2e"}}).MustRedirect()
	page := adm.Get("/projects/" + string(projectID)).MustOK()
	tok := escalationRoutingKeyTokenRe.FindString(page.Body)
	if tok == "" {
		t.Fatalf("journey/escalation: no rk_ token found on project detail page; body: %s", page.Body)
	}
	return tok
}

// escalationOpenAlert opens (or bumps) an alert through POST /v1/alerts,
// authenticated with a routing-key bearer token — see internal/ingest/alerts.go
// and TestAlertsHandler_OpenTrigger for the body shape and auth header.
func escalationOpenAlert(t *testing.T, a *apptest.App, token, dedupKey, title string) {
	t.Helper()
	body := fmt.Sprintf(`{"event_action":"trigger","dedup_key":%q,"title":%q,"severity":"error"}`, dedupKey, title)
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	a.Anon().Do(req).MustStatus(http.StatusAccepted)
}

// escalationAlignClock points the fixture's fake Clock at the real OpenedAt
// timestamp the alert identified by dedupKey was stamped with — ingest/
// alerts.go stamps Alert.OpenedAt with time.Now().UTC(), not the fixture's
// Clock, so escalator ticks (whose stage-0 threshold is OpenedAt+0, and
// whose stage-2 threshold is OpenedAt+300s) need the fake Clock pinned to
// that exact value, not a second, independent time.Now() read of our own.
// Two separate wall-clock reads a few instructions apart are usually within
// a millisecond of each other, but under a GC pause or a loaded CI runner
// they can differ by more — which would flake the +299s/+300s stage-2
// boundary this test exercises. Reading the row back removes that race
// entirely. Same fixture gap as monitorAlignClock in journey_monitor_test.go
// documents in full: without alignment at all, apptest's fake Clock stays
// pinned near its hardcoded seedClockStart, permanently behind every such
// real timestamp, and stage 0 never fires. No production code changed.
func escalationAlignClock(t *testing.T, a *apptest.App, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string) {
	t.Helper()
	al, err := a.C.Meta.LookupOpenAlertByDedup(a.OrgCtx(orgID), orgID, projectID, dedupKey)
	if err != nil || al == nil {
		t.Fatalf("journey/escalation: LookupOpenAlertByDedup(%s): %v", dedupKey, err)
	}
	a.Clock.Set(al.OpenedAt)
}

// escalationAlertHref finds the /alerts/{id} link for the row whose link
// text is exactly title, on a rendered alerts-list page — alerts_list.html
// renders each row as `<a href="/alerts/{{$a.ID}}" class="...">{{$a.Title}}</a>`.
func escalationAlertHref(t *testing.T, body, title string) string {
	t.Helper()
	re := regexp.MustCompile(`href="(/alerts/[^"]+)"[^>]*>` + regexp.QuoteMeta(title))
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("journey/escalation: no alert link found for title %q; body: %s", title, body)
	}
	return m[1]
}

// TestJourneyEscalationStages drives a two-stage escalation policy: stage 1
// fires immediately to the seeded channel, stage 2 fires 300s later to a
// second webhook channel. A second alert proves ack freezes escalation.
func TestJourneyEscalationStages(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()
			orgCtx := a.OrgCtx(s.OrgID)

			ch2 := &domain.NotificationChannel{
				ID: "ch_stage2", OrgID: s.OrgID, Name: "stage2", Kind: domain.NotifyWebhook,
				Config: map[string]string{"url": "http://recorder2"}, CreatedAt: a.Clock.Now(),
			}
			if err := a.C.Meta.CreateNotificationChannel(orgCtx, ch2); err != nil {
				t.Fatalf("journey/escalation: CreateNotificationChannel: %v", err)
			}

			pol, err := a.C.Meta.GetEscalationPolicy(orgCtx, s.OrgID, s.PolicyID)
			if err != nil {
				t.Fatalf("journey/escalation: GetEscalationPolicy: %v", err)
			}
			pol.Stages = []domain.EscalationStage{
				{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{s.ChannelID}},
				{DelaySeconds: 300, ChannelIDs: []domain.NotificationChannelID{ch2.ID}},
			}
			if err := a.C.Meta.UpsertEscalationPolicy(orgCtx, pol); err != nil {
				t.Fatalf("journey/escalation: UpsertEscalationPolicy: %v", err)
			}

			rkToken := escalationRoutingKeyToken(t, adm, s.ProjectID)

			escalationOpenAlert(t, a, rkToken, "esc-alert-1", "Escalation Test Alert One")
			escalationAlignClock(t, a, s.OrgID, s.ProjectID, "esc-alert-1")

			a.TickEscalator()
			sent := a.Notify.Sent()
			if len(sent) != 1 || sent[0].Channel.ID != s.ChannelID {
				t.Fatalf("journey/escalation: after t0 tick, Sent() = %+v, want exactly 1 entry for channel %s", sent, s.ChannelID)
			}

			a.Clock.Advance(299 * time.Second)
			a.TickEscalator()
			sent = a.Notify.Sent()
			if len(sent) != 1 {
				t.Fatalf("journey/escalation: after +299s tick, Sent() = %+v, want still 1 entry (stage 2 threshold not reached)", sent)
			}

			a.Clock.Advance(1 * time.Second)
			a.TickEscalator()
			sent = a.Notify.Sent()
			if len(sent) != 2 || sent[1].Channel.ID != ch2.ID {
				t.Fatalf("journey/escalation: after +300s tick, Sent() = %+v, want 2 entries, second for channel %s", sent, ch2.ID)
			}

			// Second alert: ack freezes escalation before stage 2 can fire.
			a.Notify.Reset()
			escalationOpenAlert(t, a, rkToken, "esc-alert-2", "Escalation Test Alert Two")
			escalationAlignClock(t, a, s.OrgID, s.ProjectID, "esc-alert-2")
			a.TickEscalator()
			sent = a.Notify.Sent()
			if len(sent) != 1 || sent[0].Channel.ID != s.ChannelID {
				t.Fatalf("journey/escalation: second alert, after t0 tick, Sent() = %+v, want exactly 1 entry for channel %s", sent, s.ChannelID)
			}

			openList := adm.Get("/alerts").MustOK()
			href := escalationAlertHref(t, openList.Body, "Escalation Test Alert Two")
			adm.PostForm(href+"/ack", nil).MustRedirect()

			a.Clock.Advance(600 * time.Second)
			a.TickEscalator()
			sent = a.Notify.Sent()
			if len(sent) != 1 {
				t.Fatalf("journey/escalation: after ack + 600s tick, Sent() = %+v, want exactly 1 entry (escalation stayed frozen)", sent)
			}
		})
	}
}
