// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneyRoles pins hardening D1: responders act on incidents, owners and
// admins change configuration, viewers read. One representative route per
// class per role, on both dialects.
func TestJourneyRoles(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		a.CreateUser("viewer@example.com", "pw-viewer-123", "viewer")
		a.CreateUser("resp@example.com", "pw-resp-12345", "responder")
		viewer := a.Login("viewer@example.com", "pw-viewer-123")
		resp := a.Login("resp@example.com", "pw-resp-12345")
		admin := a.Admin()

		snooze := "/projects/" + string(seed.ProjectID) + "/snooze"
		form := url.Values{"duration": {"30m"}}

		// Incident action: viewer no, responder yes, admin yes.
		viewer.PostForm(snooze, form).MustStatus(http.StatusForbidden).Contains("Not allowed")
		if r := resp.PostForm(snooze, form); r.Code == http.StatusForbidden {
			t.Fatalf("responder snooze: 403; body %s", r.Body)
		}
		if r := admin.PostForm(snooze, form); r.Code == http.StatusForbidden {
			t.Fatalf("admin snooze: 403")
		}

		// Configuration: viewer no, responder no, admin yes.
		mon := url.Values{
			"kind": {"uptime"}, "name": {"role-probe"}, "project_id": {string(seed.ProjectID)},
			"url": {"https://example.com/"}, "method": {"GET"}, "expected_status": {"200"},
			"timeout_seconds": {"10"}, "expected_every_seconds": {"60"},
		}
		viewer.PostForm("/monitors", mon).MustStatus(http.StatusForbidden)
		resp.PostForm("/monitors", mon).MustStatus(http.StatusForbidden)
		if r := admin.PostForm("/monitors", mon); r.Code == http.StatusForbidden {
			t.Fatalf("admin create monitor: 403")
		}

		// HTMX callers get a fragment, not a page.
		req := httptestForm(snooze, form)
		req.Header.Set("HX-Request", "true")
		viewer.Do(req).MustStatus(http.StatusForbidden).Contains("Your role cannot do that").NotContains("<html")

		// JSON: API keys are admin-only to list and mint (hardening D2).
		viewer.Get("/api/v1/apikeys").MustStatus(http.StatusForbidden).Contains(`"forbidden"`)
		resp.PostJSON("/api/v1/apikeys", map[string]string{"name": "ci"}).MustStatus(http.StatusForbidden)
		var minted struct {
			Token string `json:"token"`
		}
		admin.PostJSON("/api/v1/apikeys", map[string]string{"name": "ci"}).MustOK().JSON(&minted)
		if minted.Token == "" {
			t.Fatal("admin mint returned no token")
		}

		// A key acts as admin for projects, monitors, alerts and channels but
		// may not add a human or mint a successor (hardening D2).
		bearer := func(method, path string, body string) *apptest.Resp {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+minted.Token)
			req.Header.Set("Content-Type", "application/json")
			return a.Anon().Do(req)
		}
		bearer(http.MethodGet, "/api/v1/projects", "").MustOK()
		bearer(http.MethodPost, "/api/v1/apikeys", `{"name":"successor"}`).MustStatus(http.StatusForbidden)
		bearer(http.MethodGet, "/api/v1/apikeys", "").MustStatus(http.StatusForbidden)
		bearer(http.MethodPost, "/api/v1/members/invite", `{"email":"x@example.com","role":"admin"}`).MustStatus(http.StatusForbidden)
		bearer(http.MethodGet, "/api/v1/members", "").MustStatus(http.StatusForbidden)
		// denyAPIKeyPrincipal runs before the handler, so the id never resolves;
		// any literal exercises the remaining two humanOnly routes.
		bearer(http.MethodDelete, "/api/v1/apikeys/ak_nope", "").MustStatus(http.StatusForbidden)
		bearer(http.MethodDelete, "/api/v1/invitations/inv_nope", "").MustStatus(http.StatusForbidden)

		// Reading stays open to everyone with a membership.
		viewer.Get("/alerts").MustOK()
		viewer.Get("/api/v1/projects").MustOK()
	})
}
