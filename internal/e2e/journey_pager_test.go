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

// pagerRoutingKeyTokenRe matches a routing-key token on the project detail
// page's "Alert routing keys" table (HTML-only, same as DSN tokens).
var pagerRoutingKeyTokenRe = regexp.MustCompile(`rk_[A-Za-z0-9_-]+`)

// pagerRoutingKeyToken creates a routing key for projectID through the
// project detail page's form and scrapes its token back out of the page.
func pagerRoutingKeyToken(t *testing.T, adm *apptest.Session, projectID domain.ProjectID) string {
	t.Helper()
	adm.PostForm("/projects/"+string(projectID)+"/routing-keys", url.Values{"name": {"pager-e2e"}}).MustRedirect()
	page := adm.Get("/projects/" + string(projectID)).MustOK()
	tok := pagerRoutingKeyTokenRe.FindString(page.Body)
	if tok == "" {
		t.Fatalf("journey/pager: no rk_ token found on project detail page; body: %s", page.Body)
	}
	return tok
}

// pagerOpenAlert opens an alert through POST /v1/alerts, authenticated with
// a routing-key bearer token (internal/ingest/alerts.go).
func pagerOpenAlert(t *testing.T, a *apptest.App, token, dedupKey, title string) {
	t.Helper()
	body := fmt.Sprintf(`{"event_action":"trigger","dedup_key":%q,"title":%q,"severity":"error"}`, dedupKey, title)
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	a.Anon().Do(req).MustStatus(http.StatusAccepted)
}

// pagerRotationID pulls the new rotation's ID out of the Location header of
// the redirect POST /rotations returns.
func pagerRotationID(t *testing.T, loc string) string {
	t.Helper()
	id := strings.TrimPrefix(loc, "/rotations/")
	if id == "" || id == loc {
		t.Fatalf("journey/pager: unexpected redirect Location %q from POST /rotations", loc)
	}
	return id
}

// pagerAlignClock points the fixture's fake Clock at real wall-clock time,
// right after an HTTP call that stamped a row with real time.Now().UTC() —
// ingest/alerts.go stamps Alert.OpenedAt that way, and rotationFromForm
// (internal/web/handlers/rotations.go) computes a rotation's AnchorAt the
// same way — and before the escalator tick or ResolveOnCall call that must
// see it as "now". Full writeup in journey_monitor_test.go's
// monitorAlignClock: without this, apptest's fake Clock stays pinned near
// its hardcoded seedClockStart, permanently behind every such real
// timestamp, so a stage-0 (delay 0) dispatch never clears its
// `now.Before(threshold)` gate. No production code changed.
func pagerAlignClock(a *apptest.App) {
	a.Clock.Set(time.Now().UTC())
}

// TestJourneyPagerTakeThePager drives on-call delivery: an escalation stage
// targeting a rotation pages whoever the rotation resolves to; after that
// person takes the pager, a fresh alert pages them regardless of rotation
// position.
func TestJourneyPagerTakeThePager(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()
			orgCtx := a.OrgCtx(s.OrgID)

			const passA, passB = "pager-pass-A1", "pager-pass-B1"
			uidA := a.CreateUser("pager-a@example.com", passA, domain.RoleResponder)
			uidB := a.CreateUser("pager-b@example.com", passB, domain.RoleResponder)
			sessB := a.Login("pager-b@example.com", passB)

			// Rotation setup is configuration (routeRoles: POST /rotations and
			// POST /rotations/{id} are admin-only), so the admin session does
			// it — A and B are responders, and their part of this journey is
			// taking the pager, not configuring the roster. Create (auto-seeds
			// roster with the caller, admin) then save the full two-person
			// roster — rotationFromForm only accepts the roster it's given on
			// "save"; POST /rotations itself always overwrites user_ids with
			// the caller, so a second request is how the form flow (JS
			// add_member + Save on the detail page) ends up with both members.
			// No direct c.Meta.CreateRotation call needed.
			created := adm.PostForm("/rotations", url.Values{
				"name":         {"Pager Rotation"},
				"cadence":      {"weekly"},
				"handoff_day":  {"monday"},
				"handoff_time": {"09:00"},
				"timezone":     {"UTC"},
			}).MustRedirect()
			rotID := pagerRotationID(t, created.Header.Get("Location"))

			adm.PostForm("/rotations/"+rotID, url.Values{
				"action":       {"save"},
				"name":         {"Pager Rotation"},
				"cadence":      {"weekly"},
				"handoff_day":  {"monday"},
				"handoff_time": {"09:00"},
				"timezone":     {"UTC"},
				"user_ids":     {string(uidA), string(uidB)},
			}).MustRedirect()

			pol, err := a.C.Meta.GetEscalationPolicy(orgCtx, s.OrgID, s.PolicyID)
			if err != nil {
				t.Fatalf("journey/pager: GetEscalationPolicy: %v", err)
			}
			pol.Stages = []domain.EscalationStage{
				{DelaySeconds: 0, OnCallTargets: []domain.OnCallTarget{{RotationID: domain.RotationID(rotID), Offset: 0}}},
			}
			if err := a.C.Meta.UpsertEscalationPolicy(orgCtx, pol); err != nil {
				t.Fatalf("journey/pager: UpsertEscalationPolicy: %v", err)
			}

			rkToken := pagerRoutingKeyToken(t, adm, s.ProjectID)

			pagerOpenAlert(t, a, rkToken, "pager-alert-1", "Pager Test Alert One")
			pagerAlignClock(a)
			at := a.Clock.Now()
			wantUID, err := a.C.Meta.ResolveOnCall(orgCtx, s.OrgID, domain.RotationID(rotID), 0, at)
			if err != nil || wantUID == nil {
				t.Fatalf("journey/pager: ResolveOnCall(offset=0, at=%v) = %v, %v", at, wantUID, err)
			}
			wantUser, err := a.C.Meta.GetUserByID(a.Ctx(), *wantUID)
			if err != nil || wantUser == nil {
				t.Fatalf("journey/pager: GetUserByID(%s): %v, %v", *wantUID, wantUser, err)
			}

			a.TickEscalator()
			sent := a.Notify.Sent()
			if len(sent) != 1 || sent[0].N.OverrideRecipient != wantUser.Email {
				t.Fatalf("journey/pager: Sent() = %+v, want exactly 1 entry with OverrideRecipient %q (rotation resolved to %s at %v)",
					sent, wantUser.Email, *wantUID, at)
			}

			// B takes the pager, overriding rotation position.
			sessB.PostForm("/rotations/"+rotID+"/take-pager", url.Values{
				"duration_kind": {"24h"},
			}).MustRedirect()

			a.Notify.Reset()
			pagerOpenAlert(t, a, rkToken, "pager-alert-2", "Pager Test Alert Two")
			pagerAlignClock(a)
			a.TickEscalator()
			sent = a.Notify.Sent()
			if len(sent) != 1 || sent[0].N.OverrideRecipient != "pager-b@example.com" {
				t.Fatalf("journey/pager: after take-pager, Sent() = %+v, want exactly 1 entry with OverrideRecipient %q", sent, "pager-b@example.com")
			}
		})
	}
}
