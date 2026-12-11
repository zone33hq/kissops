// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"net/http"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type ctxKey int

const (
	ctxKeyUser ctxKey = iota
	ctxKeyActiveOrg
	ctxKeyMemberships
	ctxKeyUserEmail
)

// MetaForAuth is the narrow MetaStore subset used by middleware.
type MetaForAuth interface {
	LookupSession(ctx context.Context, token string) (*domain.Session, error)
	GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error)
	ListMembershipsForUser(ctx context.Context, id domain.UserID) ([]domain.Membership, error)
	// ListOrgsForUser backs the deterministic fallback below: memberships
	// carry no defined order, so picking ms[0] when the cookie is absent or
	// stale would be whatever order the query happened to return, not the
	// "earliest joined_at, then name" O4 promises.
	ListOrgsForUser(ctx context.Context, id domain.UserID) ([]domain.OrgMembership, error)
}

// SessionMiddleware decodes the "sess" cookie, loads the user + memberships,
// and decodes the "active_org" cookie. Anonymous requests pass through; gating
// is the responsibility of RequireUser below.
func SessionMiddleware(meta MetaForAuth, signer *Signer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if c, err := r.Cookie("sess"); err == nil {
				if token, ok := signer.Verify(c.Value); ok {
					if sess, err := meta.LookupSession(ctx, token); err == nil {
						if u, err := meta.GetUserByID(ctx, sess.UserID); err == nil {
							ms, _ := meta.ListMembershipsForUser(ctx, u.ID)
							ctx = context.WithValue(ctx, ctxKeyUser, u.ID)
							ctx = context.WithValue(ctx, ctxKeyUserEmail, u.Email)
							ctx = context.WithValue(ctx, ctxKeyMemberships, ms)
							if oc, err := r.Cookie("active_org"); err == nil {
								if org, ok := signer.Verify(oc.Value); ok && hasMembership(ms, domain.OrgID(org)) {
									ctx = withActiveOrg(ctx, domain.OrgID(org))
								}
							}
							if _, ok := ActiveOrgFromContext(ctx); !ok && len(ms) > 0 {
								// Deterministic fallback (O4): ms carries no
								// order, so ask ListOrgsForUser, whose own
								// order (joined_at, then name) is what the
								// switcher and /api/v1/auth/me already show.
								// Only paid on the path that needs it — a
								// valid cookie never reaches here, and with
								// exactly one membership there is only one
								// possible fallback, so there is nothing for
								// an ordering to change: every self-hosted
								// request and every SaaS user who never
								// switched would otherwise pay for this query
								// on every request for no reason.
								fallback := ms[0].OrgID
								if len(ms) > 1 {
									if orgs, err := meta.ListOrgsForUser(ctx, u.ID); err == nil && len(orgs) > 0 {
										fallback = orgs[0].OrgID
									}
								}
								ctx = withActiveOrg(ctx, fallback)
							}
						}
					}
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireUser redirects anonymous requests to /login.
func RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func UserFromContext(ctx context.Context) (domain.UserID, bool) {
	v, ok := ctx.Value(ctxKeyUser).(domain.UserID)
	return v, ok
}

// withActiveOrg records the active org for the request AND binds the storage
// tenant scope to it. They must be set together: the first decides what the
// handlers ask for, the second decides what the database will hand back.
func withActiveOrg(ctx context.Context, orgID domain.OrgID) context.Context {
	return tenant.With(context.WithValue(ctx, ctxKeyActiveOrg, orgID), orgID)
}

func ActiveOrgFromContext(ctx context.Context) (domain.OrgID, bool) {
	v, ok := ctx.Value(ctxKeyActiveOrg).(domain.OrgID)
	return v, ok
}

func MembershipsFromContext(ctx context.Context) ([]domain.Membership, bool) {
	v, ok := ctx.Value(ctxKeyMemberships).([]domain.Membership)
	return v, ok
}

func UserEmailFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(ctxKeyUserEmail).(string)
	return v, ok
}

func hasMembership(ms []domain.Membership, orgID domain.OrgID) bool {
	for _, m := range ms {
		if m.OrgID == orgID {
			return true
		}
	}
	return false
}

// WithUserForTest returns a derived context carrying the given user ID. ONLY
// for use in tests — production code should rely on SessionMiddleware.
func WithUserForTest(ctx context.Context, uid domain.UserID) context.Context {
	return context.WithValue(ctx, ctxKeyUser, uid)
}

// WithUserEmailForTest mirrors WithUserForTest for the user-email key.
func WithUserEmailForTest(ctx context.Context, email string) context.Context {
	return context.WithValue(ctx, ctxKeyUserEmail, email)
}

// WithActiveOrgForTest mirrors WithUserForTest for the active-org key.
func WithActiveOrgForTest(ctx context.Context, orgID domain.OrgID) context.Context {
	return withActiveOrg(ctx, orgID)
}

// WithMembershipsForTest mirrors WithUserForTest for the memberships key.
func WithMembershipsForTest(ctx context.Context, ms []domain.Membership) context.Context {
	return context.WithValue(ctx, ctxKeyMemberships, ms)
}
