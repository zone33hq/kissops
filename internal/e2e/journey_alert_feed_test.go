// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

type feedItem struct {
	Key      string `json:"key"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Project  string `json:"project"`
	Reason   string `json:"reason"`
	URL      string `json:"url"`
}

type feedBody struct {
	Now    string     `json:"now"`
	Alerts []feedItem `json:"alerts"`
}

func getFeed(t *testing.T, s *apptest.Session, mode string, since time.Time) feedBody {
	t.Helper()
	q := url.Values{"mode": {mode}}
	if !since.IsZero() {
		q.Set("since", since.UTC().Format(time.RFC3339Nano))
	}
	var out feedBody
	resp := s.Get("/alerts/feed?" + q.Encode()).MustOK()
	resp.JSON(&out)
	if out.Alerts == nil {
		t.Fatalf("feed alerts is null, want an array; body: %s", resp.Body)
	}
	if _, err := time.Parse(time.RFC3339Nano, out.Now); err != nil {
		t.Fatalf("feed now = %q is not RFC3339: %v", out.Now, err)
	}
	return out
}

func feedReasons(items []feedItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Reason)
	}
	return out
}

func TestJourneyAlertFeed(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		adm := a.Admin()
		orgCtx := a.OrgCtx(s.OrgID)
		start := time.Now().UTC().Add(-time.Minute)

		const passB = "feed-pass-B1"
		uidB := a.CreateUser("feed-b@example.com", passB, domain.RoleResponder)
		sessB := a.Login("feed-b@example.com", passB)

		// Stage 1 pages the seeded channel and user B by name.
		pol, err := a.C.Meta.GetEscalationPolicy(orgCtx, s.OrgID, s.PolicyID)
		if err != nil {
			t.Fatalf("GetEscalationPolicy: %v", err)
		}
		pol.Stages = []domain.EscalationStage{{
			DelaySeconds: 0,
			ChannelIDs:   []domain.NotificationChannelID{s.ChannelID},
			UserIDs:      []domain.UserID{uidB},
		}}
		if err := a.C.Meta.UpsertEscalationPolicy(orgCtx, pol); err != nil {
			t.Fatalf("UpsertEscalationPolicy: %v", err)
		}

		const title = "Feed Journey Alert"
		token := escalationRoutingKeyToken(t, adm, s.ProjectID)
		escalationOpenAlert(t, a, token, "feed-1", title)
		escalationAlignClock(t, a, s.OrgID, s.ProjectID, "feed-1")
		a.TickEscalator()

		href := escalationAlertHref(t, adm.Get("/alerts?status=open&scope=global").MustOK().Body, title)
		alertID := strings.TrimPrefix(href, "/alerts/")

		// all: the admin sees the new alert as "fired".
		all := getFeed(t, adm, "all", start)
		if len(all.Alerts) != 1 {
			t.Fatalf("all = %+v, want 1 alert", all.Alerts)
		}
		got := all.Alerts[0]
		if got.ID != alertID || got.Key != alertID || got.Reason != "fired" || got.URL != href ||
			got.Title != title || got.Severity != "error" || got.Project != s.ProjectSlug {
			t.Errorf("all[0] = %+v", got)
		}

		// mine: nobody paged the admin; B was paged by name.
		if mine := getFeed(t, adm, "mine", start); len(mine.Alerts) != 0 {
			t.Errorf("admin mine = %+v, want none", mine.Alerts)
		}
		mineB := getFeed(t, sessB, "mine", start)
		if len(mineB.Alerts) != 1 || mineB.Alerts[0].Reason != "paged" || mineB.Alerts[0].ID != alertID {
			t.Fatalf("B mine = %+v, want one paged entry for %s", mineB.Alerts, alertID)
		}
		if !strings.HasPrefix(mineB.Alerts[0].Key, "tl_") {
			t.Errorf("mine key = %q, want the timeline entry id", mineB.Alerts[0].Key)
		}

		// Cursor handling.
		if old := getFeed(t, adm, "all", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)); len(old.Alerts) != 1 {
			t.Errorf("since=2000 = %+v, want the alert (clamped to one hour, not rejected)", old.Alerts)
		}
		if future := getFeed(t, adm, "all", time.Now().UTC().Add(time.Hour)); len(future.Alerts) != 0 {
			t.Errorf("since=+1h = %+v, want none", future.Alerts)
		}
		getFeed(t, adm, "all", time.Time{}) // missing since: must answer 200 with a usable now
		adm.Get("/alerts/feed?mode=all&since=not-a-time").MustOK()
		adm.Get("/alerts/feed?mode=everything").MustStatus(http.StatusBadRequest)
		a.Anon().Get("/alerts/feed?mode=all").MustRedirect()

		// Assignment: assigning to yourself is not news; being assigned is.
		adm.PostForm(href+"/assign", url.Values{"user_id": {string(s.AdminID)}}).MustRedirect()
		if mine := getFeed(t, adm, "mine", start); len(mine.Alerts) != 0 {
			t.Errorf("admin mine after self-assign = %+v, want none", mine.Alerts)
		}
		adm.PostForm(href+"/assign", url.Values{"user_id": {string(uidB)}}).MustRedirect()
		reasons := strings.Join(feedReasons(getFeed(t, sessB, "mine", start).Alerts), ",")
		if !strings.Contains(reasons, "assigned") || !strings.Contains(reasons, "paged") {
			t.Errorf("B mine reasons = %q, want both paged and assigned", reasons)
		}

		// A project-scoped member must not learn about an alert elsewhere.
		const projHidden = domain.ProjectID("p_feed_hidden")
		now := time.Now().UTC()
		if err := a.C.Meta.CreateProject(orgCtx, &domain.Project{
			ID: projHidden, OrgID: s.OrgID, Slug: "feed-hidden", Name: "Feed Hidden", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject: %v", err)
		}
		if _, err := a.C.Meta.OpenAlert(orgCtx, &domain.Alert{
			ID: "al_feed_hidden", OrgID: s.OrgID, ProjectID: projHidden,
			Source: domain.AlertSourceTrigger, Severity: domain.SeverityError,
			Title: "Hidden Project Alert", DedupKey: "feed-hidden",
			OpenedAt: now, LastFiredAt: now, PolicyID: s.PolicyID,
		}); err != nil {
			t.Fatalf("OpenAlert hidden: %v", err)
		}
		if err := a.C.Meta.SetMemberProjectScope(orgCtx, s.OrgID, uidB, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		sessB = a.Login("feed-b@example.com", passB) // scope is read at request time; a fresh session keeps this independent of any caching
		for _, it := range getFeed(t, sessB, "all", start).Alerts {
			if it.ID == "al_feed_hidden" {
				t.Errorf("scoped member's feed leaked the hidden project's alert")
			}
		}
		foundHidden := false
		for _, it := range getFeed(t, adm, "all", start).Alerts {
			foundHidden = foundHidden || it.ID == "al_feed_hidden"
		}
		if !foundHidden {
			t.Errorf("admin feed does not contain the hidden-project alert; the scoped assertion above proves nothing")
		}

		// mine: a page aimed at the scoped member on a hidden-project alert must
		// not surface; the same page aimed at an unscoped user (the control) does.
		for _, uid := range []domain.UserID{uidB, s.AdminID} {
			if err := a.C.Meta.RecordTimeline(orgCtx, "al_feed_hidden", s.OrgID, domain.TimelineKindNotified, nil, &uid, "stage 1 · email", time.Now().UTC()); err != nil {
				t.Fatalf("RecordTimeline hidden notified: %v", err)
			}
		}
		for _, it := range getFeed(t, sessB, "mine", start).Alerts {
			if it.ID == "al_feed_hidden" {
				t.Errorf("scoped member's mine feed leaked the hidden project's alert")
			}
		}
		foundHiddenMine := false
		for _, it := range getFeed(t, adm, "mine", start).Alerts {
			foundHiddenMine = foundHiddenMine || it.ID == "al_feed_hidden"
		}
		if !foundHiddenMine {
			t.Errorf("admin mine feed lacks the hidden-project page; the scoped mine assertion above proves nothing")
		}

		// The page limit must apply after the scope filter: 25 newer hidden
		// alerts must not push the member's own visible alert off the page.
		base := time.Now().UTC()
		if _, err := a.C.Meta.OpenAlert(orgCtx, &domain.Alert{
			ID: "al_feed_visible_old", OrgID: s.OrgID, ProjectID: s.ProjectID,
			Source: domain.AlertSourceTrigger, Severity: domain.SeverityError,
			Title: "Visible Older Alert", DedupKey: "feed-visible-old",
			OpenedAt: base, LastFiredAt: base, PolicyID: s.PolicyID,
		}); err != nil {
			t.Fatalf("OpenAlert visible: %v", err)
		}
		for i := 0; i < 25; i++ {
			at := base.Add(time.Duration(i+1) * 5 * time.Millisecond)
			if _, err := a.C.Meta.OpenAlert(orgCtx, &domain.Alert{
				ID: domain.AlertID(fmt.Sprintf("al_feed_flood_%02d", i)), OrgID: s.OrgID, ProjectID: projHidden,
				Source: domain.AlertSourceTrigger, Severity: domain.SeverityError,
				Title: "Flood", DedupKey: fmt.Sprintf("feed-flood-%02d", i),
				OpenedAt: at, LastFiredAt: at, PolicyID: s.PolicyID,
			}); err != nil {
				t.Fatalf("OpenAlert flood %d: %v", i, err)
			}
		}
		foundVisible := false
		for _, it := range getFeed(t, sessB, "all", start).Alerts {
			if strings.HasPrefix(it.ID, "al_feed_flood_") || it.ID == "al_feed_hidden" {
				t.Errorf("scoped member's feed leaked hidden alert %s", it.ID)
			}
			foundVisible = foundVisible || it.ID == "al_feed_visible_old"
		}
		if !foundVisible {
			t.Errorf("scoped member lost a visible alert behind 25 newer hidden ones (limit applied before scope filter)")
		}

		// An acked alert is no longer news to anyone.
		adm.PostForm(href+"/ack", nil).MustRedirect()
		for _, it := range getFeed(t, adm, "all", start).Alerts {
			if it.ID == alertID {
				t.Errorf("acked alert still in the all feed")
			}
		}
		if mine := getFeed(t, sessB, "mine", start); len(mine.Alerts) != 0 {
			t.Errorf("B mine after ack = %+v, want none", mine.Alerts)
		}
	})
}
