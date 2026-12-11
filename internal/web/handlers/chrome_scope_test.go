// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type fakeScopeChrome struct {
	projects []domain.Project
	scope    map[domain.UserID][]domain.ProjectID
}

func (f *fakeScopeChrome) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return f.projects, nil
}

func (f *fakeScopeChrome) GetMemberProjectScope(_ context.Context, _ domain.OrgID, uid domain.UserID) ([]domain.ProjectID, error) {
	return f.scope[uid], nil
}

func (f *fakeScopeChrome) ListOrgsForUser(context.Context, domain.UserID) ([]domain.OrgMembership, error) {
	return nil, nil
}

func (f *fakeScopeChrome) CountInstanceErrorsSince(context.Context, time.Time, time.Time) (int, error) {
	return 0, nil
}

// chromeReq drives ChromeMiddleware the way the real chain does: session auth
// has already put the user, org and memberships on the context.
func chromeReq(t *testing.T, meta ChromeMetaStore, path string, uid domain.UserID, role string) (*httptest.ResponseRecorder, *Chrome) {
	t.Helper()
	var seen *Chrome
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if ch, ok := r.Context().Value(chromeKey{}).(Chrome); ok {
			seen = &ch
		}
	})
	req := httptest.NewRequest("GET", path, nil)
	ctx := auth.WithUserForTest(req.Context(), uid)
	ctx = auth.WithActiveOrgForTest(ctx, "o1")
	ctx = auth.WithMembershipsForTest(ctx, []domain.Membership{
		{OrgID: "o1", UserID: uid, Role: role},
	})
	rec := httptest.NewRecorder()
	ChromeMiddleware(meta, false, false, nil)(next).ServeHTTP(rec, req.WithContext(ctx))
	return rec, seen
}

func scopeFixture() *fakeScopeChrome {
	return &fakeScopeChrome{
		projects: []domain.Project{
			{ID: "p_a", OrgID: "o1", Name: "Client A"},
			{ID: "p_b", OrgID: "o1", Name: "Client B"},
		},
		scope: map[domain.UserID][]domain.ProjectID{
			"u_scoped": {"p_a"},
		},
	}
}

// The blocker this whole feature exists for: a contractor scoped to client A
// must not be able to open client B's data, by any URL shape. 404 rather than
// 403 so they cannot even confirm the project id exists.
func TestChrome_ScopedMemberCannotReachOtherProject(t *testing.T) {
	for _, path := range []string{
		"/projects/p_b/warroom",
		"/errors?project=p_b",
		"/logs?project=p_b",
	} {
		rec, ch := chromeReq(t, scopeFixture(), path, "u_scoped", domain.RoleViewer)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, rec.Code)
		}
		if ch != nil {
			t.Errorf("%s: handler ran — the refusal must happen before it", path)
		}
	}
}

func TestChrome_ScopedMemberReachesOwnProject(t *testing.T) {
	rec, ch := chromeReq(t, scopeFixture(), "/projects/p_a/warroom", "u_scoped", domain.RoleViewer)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ch == nil {
		t.Fatal("handler did not run")
	}
	if len(ch.Projects) != 1 || ch.Projects[0].ID != "p_a" {
		t.Fatalf("switcher shows %+v, want only p_a", ch.Projects)
	}
	if !ch.Scoped {
		t.Error("Scoped = false, want true")
	}
}

// An unscoped member must be completely unaffected — this is the "nobody has
// rows, so nobody's access changes" property that makes the migration safe.
func TestChrome_UnscopedMemberSeesEverything(t *testing.T) {
	rec, ch := chromeReq(t, scopeFixture(), "/projects/p_b/warroom", "u_free", domain.RoleViewer)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(ch.Projects) != 2 {
		t.Fatalf("switcher shows %d projects, want 2", len(ch.Projects))
	}
	if ch.Scoped {
		t.Error("Scoped = true for a member with no scope rows")
	}
}

// Without this, an org-wide list page would run its cross-project query for a
// scoped member and we would be left filtering results that a LIMIT had
// already truncated.
func TestChrome_ScopedMemberGetsDefaultProjectOnOrgWidePage(t *testing.T) {
	_, ch := chromeReq(t, scopeFixture(), "/errors", "u_scoped", domain.RoleViewer)
	if ch == nil {
		t.Fatal("handler did not run")
	}
	if ch.CurrentProjectID != "p_a" {
		t.Fatalf("CurrentProjectID = %q, want p_a", ch.CurrentProjectID)
	}
}

func TestChrome_UnscopedMemberKeepsOrgWideView(t *testing.T) {
	_, ch := chromeReq(t, scopeFixture(), "/errors", "u_free", domain.RoleViewer)
	if ch.CurrentProjectID != "" {
		t.Fatalf("CurrentProjectID = %q, want empty for an unscoped org-wide page", ch.CurrentProjectID)
	}
}

func TestChrome_OrgConfigSurfaces(t *testing.T) {
	cases := []struct {
		path string
		uid  domain.UserID
		role string
		want int
	}{
		// Scoped members lose org configuration.
		{"/channels", "u_scoped", domain.RoleViewer, http.StatusNotFound},
		{"/policies", "u_scoped", domain.RoleViewer, http.StatusNotFound},
		{"/members", "u_scoped", domain.RoleViewer, http.StatusNotFound},
		{"/api/v1/members", "u_scoped", domain.RoleViewer, http.StatusNotFound},
		// Unscoped members keep exactly today's behaviour.
		{"/channels", "u_free", domain.RoleResponder, http.StatusOK},
		{"/members", "u_free", domain.RoleResponder, http.StatusOK},
		// /rotations stays reachable: "Take the Pager" lives there and is a
		// responder gesture, not org configuration.
		{"/rotations", "u_scoped", domain.RoleViewer, http.StatusOK},
		// /usage reports instance-wide storage — owners and admins only.
		{"/usage", "u_free", domain.RoleResponder, http.StatusNotFound},
		{"/usage", "u_free", domain.RoleAdmin, http.StatusOK},
		{"/usage", "u_free", domain.RoleOwner, http.StatusOK},
	}
	for _, tc := range cases {
		rec, _ := chromeReq(t, scopeFixture(), tc.path, tc.uid, tc.role)
		if rec.Code != tc.want {
			t.Errorf("%s as %s(%s): status = %d, want %d", tc.path, tc.uid, tc.role, rec.Code, tc.want)
		}
	}
}

func TestKeepAllowedProjects(t *testing.T) {
	type row struct{ pid domain.ProjectID }
	of := func(r row) domain.ProjectID { return r.pid }
	rows := []row{{"p_a"}, {"p_b"}, {""}}

	// Unscoped context: untouched.
	if got := KeepAllowedProjects(context.Background(), rows, of); len(got) != 3 {
		t.Fatalf("unscoped filter dropped rows: %+v", got)
	}

	ctx := context.WithValue(context.Background(), chromeKey{}, Chrome{
		Scoped:   true,
		Projects: []domain.Project{{ID: "p_a"}},
	})
	got := KeepAllowedProjects(ctx, rows, of)
	// p_a kept, p_b dropped, and the org-level row (empty project) kept.
	if len(got) != 2 || got[0].pid != "p_a" || got[1].pid != "" {
		t.Fatalf("filtered = %+v, want [p_a, org-level]", got)
	}
}

type fakeSaasChrome struct {
	fakeScopeChrome
	orgs []domain.OrgMembership
}

func (f *fakeSaasChrome) ListOrgsForUser(context.Context, domain.UserID) ([]domain.OrgMembership, error) {
	return f.orgs, nil
}

// TestChromeMiddlewareSaaSPopulatesSwitcher pins O2/O5: on a SaaS instance
// the switcher gets the org name and the ordered membership list; on
// self-hosted (saas=false) ListOrgsForUser is never even called.
func TestChromeMiddlewareSaaSPopulatesSwitcher(t *testing.T) {
	meta := &fakeSaasChrome{
		fakeScopeChrome: *scopeFixture(),
		orgs: []domain.OrgMembership{
			{OrgID: "o1", Name: "Alpha", Role: domain.RoleOwner},
			{OrgID: "o2", Name: "Bravo", Role: domain.RoleViewer},
		},
	}
	req := httptest.NewRequest("GET", "/", nil)
	ctx := auth.WithUserForTest(req.Context(), "u1")
	ctx = auth.WithActiveOrgForTest(ctx, "o1")
	ctx = auth.WithMembershipsForTest(ctx, []domain.Membership{{OrgID: "o1", UserID: "u1", Role: domain.RoleOwner}})
	var seen *Chrome
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if ch, ok := r.Context().Value(chromeKey{}).(Chrome); ok {
			seen = &ch
		}
	})
	rec := httptest.NewRecorder()
	ChromeMiddleware(meta, false, true, nil)(next).ServeHTTP(rec, req.WithContext(ctx))
	if seen == nil || !seen.SaaS || seen.OrgName != "Alpha" || len(seen.Orgs) != 2 {
		t.Fatalf("chrome = %+v", seen)
	}

	// saas=false: no dropdown data at all, even with the same fixture.
	seen = nil
	ChromeMiddleware(meta, false, false, nil)(next).ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
	if seen == nil || seen.SaaS || seen.OrgName != "" || seen.Orgs != nil {
		t.Fatalf("self-hosted chrome = %+v, want SaaS false and no org data", seen)
	}
}
