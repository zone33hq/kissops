// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeMeta struct {
	user    *domain.User
	session *domain.Session
	members map[domain.UserID][]domain.Membership
	orgs    map[domain.UserID][]domain.OrgMembership

	// orgsCalls counts ListOrgsForUser invocations, for tests pinning when
	// the fallback must NOT pay for that query (finding #3: exactly one
	// membership needs no ordering at all).
	orgsCalls int
}

func (f *fakeMeta) LookupSession(ctx context.Context, token string) (*domain.Session, error) {
	if f.session == nil || f.session.Token != token {
		return nil, domain.ErrNotFound
	}
	return f.session, nil
}
func (f *fakeMeta) GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error) {
	if f.user == nil || f.user.ID != id {
		return nil, domain.ErrNotFound
	}
	return f.user, nil
}
func (f *fakeMeta) ListMembershipsForUser(ctx context.Context, id domain.UserID) ([]domain.Membership, error) {
	return f.members[id], nil
}
func (f *fakeMeta) ListOrgsForUser(ctx context.Context, id domain.UserID) ([]domain.OrgMembership, error) {
	f.orgsCalls++
	return f.orgs[id], nil
}

func TestSessionMiddleware_AcceptsValidCookie(t *testing.T) {
	signer := NewSigner([]byte("k"))
	meta := &fakeMeta{
		user:    &domain.User{ID: "u_1", Email: "a@b.co"},
		session: &domain.Session{Token: "sess_1", UserID: "u_1", ExpiresAt: time.Now().Add(time.Hour)},
		members: map[domain.UserID][]domain.Membership{
			"u_1": {{OrgID: "org_1", UserID: "u_1", Role: "owner"}},
		},
	}
	mw := SessionMiddleware(meta, signer)

	var seenUser domain.UserID
	var seenOrg domain.OrgID
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUser, _ = UserFromContext(r.Context())
		seenOrg, _ = ActiveOrgFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: signer.Sign("sess_1")})
	req.AddCookie(&http.Cookie{Name: "active_org", Value: signer.Sign("org_1")})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status: %d", rec.Code)
	}
	if seenUser != "u_1" {
		t.Fatalf("user: %q", seenUser)
	}
	if seenOrg != "org_1" {
		t.Fatalf("active org: %q", seenOrg)
	}
}

func TestSessionMiddleware_NoCookieAllowsAnonymous(t *testing.T) {
	mw := SessionMiddleware(&fakeMeta{}, NewSigner([]byte("k")))
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); ok {
			t.Fatalf("expected no user in context")
		}
		w.WriteHeader(204)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 204 {
		t.Fatalf("status: %d", rec.Code)
	}
}

// TestSessionMiddleware_FallbackUsesDeterministicOrder pins O4: the fallback
// must use ListOrgsForUser's order, not whatever order
// ListMembershipsForUser's unordered query happens to return.
func TestSessionMiddleware_FallbackUsesDeterministicOrder(t *testing.T) {
	signer := NewSigner([]byte("k"))
	meta := &fakeMeta{
		user:    &domain.User{ID: "u_1", Email: "a@b.co"},
		session: &domain.Session{Token: "sess_1", UserID: "u_1", ExpiresAt: time.Now().Add(time.Hour)},
		members: map[domain.UserID][]domain.Membership{
			// Deliberately "wrong": if the fallback still read this
			// slice's [0], it would land on org_z.
			"u_1": {{OrgID: "org_z", UserID: "u_1", Role: "owner"}, {OrgID: "org_a", UserID: "u_1", Role: "viewer"}},
		},
		orgs: map[domain.UserID][]domain.OrgMembership{
			"u_1": {{OrgID: "org_a", Name: "Alpha", Role: "viewer"}, {OrgID: "org_z", Name: "Zulu", Role: "owner"}},
		},
	}
	mw := SessionMiddleware(meta, signer)
	var seenOrg domain.OrgID
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrg, _ = ActiveOrgFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: signer.Sign("sess_1")})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if seenOrg != "org_a" {
		t.Fatalf("fallback active org = %q, want %q (ListOrgsForUser's order)", seenOrg, "org_a")
	}
}

// TestSessionMiddleware_StaleCookieFallsBackDeterministically covers a
// cookie naming an org the user no longer belongs to.
func TestSessionMiddleware_StaleCookieFallsBackDeterministically(t *testing.T) {
	signer := NewSigner([]byte("k"))
	meta := &fakeMeta{
		user:    &domain.User{ID: "u_1", Email: "a@b.co"},
		session: &domain.Session{Token: "sess_1", UserID: "u_1", ExpiresAt: time.Now().Add(time.Hour)},
		members: map[domain.UserID][]domain.Membership{
			"u_1": {{OrgID: "org_a", UserID: "u_1", Role: "viewer"}},
		},
		orgs: map[domain.UserID][]domain.OrgMembership{
			"u_1": {{OrgID: "org_a", Name: "Alpha", Role: "viewer"}},
		},
	}
	mw := SessionMiddleware(meta, signer)
	var seenOrg domain.OrgID
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrg, _ = ActiveOrgFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: signer.Sign("sess_1")})
	req.AddCookie(&http.Cookie{Name: "active_org", Value: signer.Sign("org_gone")})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if seenOrg != "org_a" {
		t.Fatalf("stale-cookie fallback = %q, want %q", seenOrg, "org_a")
	}
}

// TestSessionMiddleware_SingleMembershipSkipsListOrgsForUser pins finding #3:
// with exactly one membership there is only one possible fallback org, so
// asking ListOrgsForUser for an ordering that can't change the answer is pure
// waste — on every self-hosted request and every SaaS user who never
// switched, that is one extra store round trip per request for nothing.
func TestSessionMiddleware_SingleMembershipSkipsListOrgsForUser(t *testing.T) {
	signer := NewSigner([]byte("k"))
	meta := &fakeMeta{
		user:    &domain.User{ID: "u_1", Email: "a@b.co"},
		session: &domain.Session{Token: "sess_1", UserID: "u_1", ExpiresAt: time.Now().Add(time.Hour)},
		members: map[domain.UserID][]domain.Membership{
			"u_1": {{OrgID: "org_a", UserID: "u_1", Role: "owner"}},
		},
		orgs: map[domain.UserID][]domain.OrgMembership{
			"u_1": {{OrgID: "org_a", Name: "Alpha", Role: "owner"}},
		},
	}
	mw := SessionMiddleware(meta, signer)
	var seenOrg domain.OrgID
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOrg, _ = ActiveOrgFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: signer.Sign("sess_1")})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if seenOrg != "org_a" {
		t.Fatalf("active org = %q, want org_a", seenOrg)
	}
	if meta.orgsCalls != 0 {
		t.Fatalf("ListOrgsForUser called %d times, want 0 (single membership needs no ordering)", meta.orgsCalls)
	}
}

func TestRequireUser_RedirectsAnonymous(t *testing.T) {
	h := RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("should not run inner handler")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status: want 303, got %d", rec.Code)
	}
	if rec.Header().Get("Location") != "/login" {
		t.Fatalf("location: %q", rec.Header().Get("Location"))
	}
}
