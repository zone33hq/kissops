// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

func ctxWithRole(role string) context.Context {
	ctx := auth.WithUserForTest(context.Background(), "u1")
	ctx = auth.WithActiveOrgForTest(ctx, "org1")
	return auth.WithMembershipsForTest(ctx, []domain.Membership{{OrgID: "org1", UserID: "u1", Role: role}})
}

func TestRequireRole(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	cases := []struct {
		role, min string
		json      bool
		want      int
	}{
		{domain.RoleViewer, domain.RoleResponder, false, http.StatusForbidden},
		{domain.RoleResponder, domain.RoleResponder, false, http.StatusNoContent},
		{domain.RoleResponder, domain.RoleAdmin, true, http.StatusForbidden},
		{domain.RoleAdmin, domain.RoleAdmin, true, http.StatusNoContent},
		{domain.RoleOwner, domain.RoleAdmin, false, http.StatusNoContent},
		{"", domain.RoleViewer, false, http.StatusForbidden}, // no membership at all
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "/x", nil)
		if c.role != "" {
			req = req.WithContext(ctxWithRole(c.role))
		}
		rec := httptest.NewRecorder()
		requireRole(c.min, c.json, ok).ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("role=%q min=%q json=%v: status %d, want %d", c.role, c.min, c.json, rec.Code, c.want)
		}
		if c.want == http.StatusForbidden && c.json && !strings.Contains(rec.Body.String(), `"forbidden"`) {
			t.Errorf("json deny body = %q", rec.Body.String())
		}
	}
}

// TestForbiddenPageOffersLogout pins finding 5 of the final review: the HTML
// 403 page's only other escape hatch is a link to "/", which 403s again for
// a session with no membership at all. A POST-only logout form gives that
// session a way out.
func TestForbiddenPageOffersLogout(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(ctxWithRole(domain.RoleViewer))
	rec := httptest.NewRecorder()
	requireRole(domain.RoleAdmin, false, ok).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `action="/logout"`) {
		t.Fatalf("forbidden page missing logout form: %s", rec.Body.String())
	}
}

func TestRequireSaaS(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	cases := []struct {
		deployMode string
		want       int
	}{
		{"saas", http.StatusNoContent},
		{"self_hosted", http.StatusNotFound},
		{"", http.StatusNotFound},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/orgs/new", nil)
		rec := httptest.NewRecorder()
		requireSaaS(c.deployMode, ok).ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("deployMode=%q: status %d, want %d", c.deployMode, rec.Code, c.want)
		}
	}
}

func TestIsHumanOnly(t *testing.T) {
	cases := []struct {
		pattern string
		want    bool
	}{
		// The routes actually registered behind humanOnly today.
		{"GET /api/v1/apikeys", true},
		{"POST /api/v1/apikeys", true},
		{"DELETE /api/v1/apikeys/{id}", true},
		{"GET /api/v1/members", true},
		{"POST /api/v1/members/invite", true},
		{"DELETE /api/v1/invitations/{id}", true},
		{"GET /api/v1/agent-keys", true},
		{"POST /api/v1/agent-keys", true},
		{"DELETE /api/v1/agent-keys/{id}", true},
		// Not registered yet, but must already be covered by the prefix so a
		// future route under these paths cannot slip through ungated.
		{"DELETE /api/v1/members/{id}", true},
		{"GET /api/v1/invitations", true},
		// Unrelated routes, and a near-miss with no "/" boundary.
		{"GET /api/v1/projects", false},
		{"POST /api/v1/monitors", false},
		{"GET /api/v1/membersx", false},
		{"GET /api/v1/agent-keysx", false},
		{"GET /api/v1/agent/whoami", false},
	}
	for _, c := range cases {
		if got := isHumanOnly(c.pattern); got != c.want {
			t.Errorf("isHumanOnly(%q) = %v, want %v", c.pattern, got, c.want)
		}
	}
}

func TestMinRoleForPanicsOnUnknownMutatingRoute(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("minRoleFor did not panic for an unlisted POST route")
		}
	}()
	minRoleFor("POST /this/route/does/not/exist")
}

func TestMinRoleForDefaultsGETToViewer(t *testing.T) {
	if got := minRoleFor("GET /some/page"); got != domain.RoleViewer {
		t.Fatalf("GET default = %q, want viewer", got)
	}
}

// publicMutating are the POST routes that are not behind a session and so
// carry no org role: ingest (DSN or token authenticated), the login doors,
// and invitation acceptance. Each needs a reason; a new public POST must be
// added here on purpose.
var publicMutating = map[string]string{
	"POST /api/{project_id}/store/":    "Sentry ingest, authenticated by DSN key",
	"POST /api/{project_id}/envelope/": "Sentry ingest, authenticated by DSN key",
	"POST /v1/logs/{category}":         "ingest, bearer token",
	"POST /v1/alerts":                  "ingest, routing key",
	"POST /v1/agent/metrics":           "agent ingest, agent token",
	"POST /v1/agent/hardware":          "agent ingest, agent token",
	"POST /v1/agent/inventory":         "agent ingest, agent token",
	"POST /v1/backup/report":           "ingest, bearer token",
	"POST /v1/backup/inventory":        "ingest, bearer token",
	"POST /v1/backup/schedule":         "ingest, bearer token",
	"POST /ping/{token}":               "cron heartbeat, capability token",
	"POST /v1/ping/{name}":             "cron heartbeat by name, project ingest token",
	"POST /v1/deploys":                 "deploy marker, project ingest token",
	"POST /api/v1/auth/login":          "the login door",
	"POST /login":                      "the login door",
	"POST /logout":                     "clears the caller's own session",
	"POST /login/magic":                "magic-link request, no session yet",
	"POST /invite/accept":              "invitee has no account yet",
}

var mutatingRouteRe = regexp.MustCompile(`(?:reg|api|(?:mux|protected)\.Handle(?:Func)?)\("((?:POST|PUT|PATCH|DELETE) [^"]+)"`)

// TestEveryMutatingRouteHasARole reads server.go the way scope_leak_test.go
// does and fails when a mutating route is neither in routeRoles nor listed as
// public with a reason. The boot-time panic in minRoleFor catches the same
// omission at runtime; this catches it at `go test` without booting.
func TestEveryMutatingRouteHasARole(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	matches := mutatingRouteRe.FindAllStringSubmatch(string(src), -1)
	if len(matches) < 60 {
		t.Fatalf("only %d mutating routes found in server.go; the regex has drifted", len(matches))
	}
	seen := map[string]bool{}
	for _, m := range matches {
		pattern := m[1]
		seen[pattern] = true
		_, inTable := routeRoles[pattern]
		_, isPublic := publicMutating[pattern]
		switch {
		case inTable && isPublic:
			t.Errorf("%s is both in routeRoles and publicMutating", pattern)
		case !inTable && !isPublic:
			t.Errorf("%s is registered in server.go but has no entry in routeRoles (internal/app/authz.go) and is not listed as public", pattern)
		}
	}
	for pattern := range routeRoles {
		if strings.HasPrefix(pattern, "GET ") {
			continue
		}
		if !seen[pattern] {
			t.Errorf("routeRoles lists %s but server.go does not register it", pattern)
		}
	}
	for pattern, reason := range publicMutating {
		if reason == "" {
			t.Errorf("publicMutating %s has no reason", pattern)
		}
		if !seen[pattern] {
			t.Errorf("publicMutating lists %s but server.go does not register it", pattern)
		}
	}
}
