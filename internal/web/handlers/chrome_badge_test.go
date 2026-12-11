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

// fakeBadgeChrome is a ChromeMetaStore whose CountInstanceErrorsSince
// records the since it was called with, so the nav badge test (I15) can
// assert the cookie-derived window reached the store unchanged — and that
// it was never called at all for a non-operator, since the count costs a
// query per page load.
type fakeBadgeChrome struct {
	count    int
	called   bool
	gotSince time.Time
	projects []domain.Project
}

func (f *fakeBadgeChrome) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return f.projects, nil
}

func (f *fakeBadgeChrome) GetMemberProjectScope(context.Context, domain.OrgID, domain.UserID) ([]domain.ProjectID, error) {
	return nil, nil
}

func (f *fakeBadgeChrome) ListOrgsForUser(context.Context, domain.UserID) ([]domain.OrgMembership, error) {
	return nil, nil
}

func (f *fakeBadgeChrome) CountInstanceErrorsSince(_ context.Context, since, _ time.Time) (int, error) {
	f.called = true
	f.gotSince = since
	return f.count, nil
}

// badgeReq drives ChromeMiddleware as an owner (so InstanceOperator can be
// true) or an admin (so it can't), optionally with the seen cookie set.
func badgeReq(t *testing.T, meta ChromeMetaStore, role string, cookie string) *Chrome {
	t.Helper()
	return badgeReqWith(t, meta, role, cookie, "/projects", false)
}

// badgeReqWith is badgeReq with control over the path and the HX-Request
// header, for the "don't query on every HTMX poll / API call" cases.
func badgeReqWith(t *testing.T, meta ChromeMetaStore, role, cookie, path string, hxRequest bool) *Chrome {
	t.Helper()
	var seen *Chrome
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if ch, ok := r.Context().Value(chromeKey{}).(Chrome); ok {
			seen = &ch
		}
	})
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: InstanceSeenCookie, Value: cookie})
	}
	if hxRequest {
		req.Header.Set("HX-Request", "true")
	}
	ctx := auth.WithUserForTest(req.Context(), "u1")
	ctx = auth.WithActiveOrgForTest(ctx, "o1")
	ctx = auth.WithMembershipsForTest(ctx, []domain.Membership{
		{OrgID: "o1", UserID: "u1", Role: role},
	})
	rec := httptest.NewRecorder()
	// saas=false, self-hosted: every owner is an instance operator.
	ChromeMiddleware(meta, false, false, nil)(next).ServeHTTP(rec, req.WithContext(ctx))
	return seen
}

func TestChromeBadge_OwnerGetsInstanceErrorCount(t *testing.T) {
	meta := &fakeBadgeChrome{count: 4}
	ch := badgeReq(t, meta, domain.RoleOwner, "")
	if ch == nil {
		t.Fatal("handler did not run")
	}
	if ch.InstanceErrors != 4 {
		t.Fatalf("Chrome.InstanceErrors = %d, want 4", ch.InstanceErrors)
	}
	data := MergeChrome(context.WithValue(context.Background(), chromeKey{}, *ch), map[string]any{})
	if got, _ := data["InstanceErrors"].(int); got != 4 {
		t.Fatalf("data[InstanceErrors] = %v, want 4", data["InstanceErrors"])
	}
}

func TestChromeBadge_SeenCookieBecomesSince(t *testing.T) {
	meta := &fakeBadgeChrome{count: 4}
	badgeReq(t, meta, domain.RoleOwner, "1700000000")
	want := time.Unix(1700000000, 0)
	if !meta.gotSince.Equal(want) {
		t.Fatalf("since = %v, want %v", meta.gotSince, want)
	}
}

func TestChromeBadge_NoCookieMeansZeroSince(t *testing.T) {
	meta := &fakeBadgeChrome{count: 4}
	badgeReq(t, meta, domain.RoleOwner, "")
	if !meta.gotSince.IsZero() {
		t.Fatalf("since = %v, want zero", meta.gotSince)
	}
}

// A non-operator must get 0 AND the store must never be called: the count
// costs a query per page load, so it must not run for everyone.
func TestChromeBadge_NonOperatorGetsZeroAndNoQuery(t *testing.T) {
	meta := &fakeBadgeChrome{count: 4}
	ch := badgeReq(t, meta, domain.RoleAdmin, "")
	if ch == nil {
		t.Fatal("handler did not run")
	}
	if ch.InstanceErrors != 0 {
		t.Fatalf("Chrome.InstanceErrors = %d, want 0 for a non-operator", ch.InstanceErrors)
	}
	if meta.called {
		t.Fatal("CountInstanceErrorsSince was called for a non-operator")
	}
}

// An HTMX poll (hosts/logs/project pages re-fetch partials every few
// seconds via hx-trigger) must not re-run the count query on every tick —
// "per page load" means a real navigation, not a background partial swap.
func TestChromeBadge_HTMXRequestGetsZeroAndNoQuery(t *testing.T) {
	meta := &fakeBadgeChrome{count: 4}
	ch := badgeReqWith(t, meta, domain.RoleOwner, "", "/hosts", true)
	if ch == nil {
		t.Fatal("handler did not run")
	}
	if ch.InstanceErrors != 0 {
		t.Fatalf("Chrome.InstanceErrors = %d, want 0 for an HX-Request", ch.InstanceErrors)
	}
	if meta.called {
		t.Fatal("CountInstanceErrorsSince was called for an HX-Request")
	}
}

// Every JSON API route also runs through ChromeMiddleware (server.go's
// api() helper) — an agent or SDK hammering /api/v1 must not pay for this
// query on every call either.
func TestChromeBadge_APIRequestGetsZeroAndNoQuery(t *testing.T) {
	meta := &fakeBadgeChrome{count: 4}
	ch := badgeReqWith(t, meta, domain.RoleOwner, "", "/api/v1/projects", false)
	if ch == nil {
		t.Fatal("handler did not run")
	}
	if ch.InstanceErrors != 0 {
		t.Fatalf("Chrome.InstanceErrors = %d, want 0 for /api/*", ch.InstanceErrors)
	}
	if meta.called {
		t.Fatal("CountInstanceErrorsSince was called for /api/*")
	}
}
