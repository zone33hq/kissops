// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// MetaForAPIKey is the narrow MetaStore subset used by APIKeyMiddleware.
type MetaForAPIKey interface {
	LookupAPIKeyByHash(ctx context.Context, hash string) (*domain.APIKey, error)
	TouchAPIKey(ctx context.Context, orgID domain.OrgID, id domain.APIKeyID, at time.Time) error
}

// APIKeyMiddleware authenticates machine-to-machine requests carrying an
// `Authorization: Bearer kops_…` header. On a valid key it hydrates the SAME
// context keys SessionMiddleware sets — an active org plus a synthetic
// service-principal user + admin membership — so downstream JSON handlers that
// rely on ActiveOrgFromContext / UserFromContext work unchanged.
//
// It is a no-op when a session user is already present (cookie auth wins) or
// when no kops_ bearer token is supplied, so it chains harmlessly after
// SessionMiddleware.
func APIKeyMiddleware(meta MetaForAPIKey) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			if _, ok := UserFromContext(ctx); !ok {
				if tok := bearerToken(r); strings.HasPrefix(tok, "kops_") {
					if k, err := meta.LookupAPIKeyByHash(ctx, domain.HashAPIKey(tok)); err == nil {
						uid := domain.UserID("svc_" + string(k.ID))
						ctx = context.WithValue(ctx, ctxKeyUser, uid)
						ctx = context.WithValue(ctx, ctxKeyUserEmail, k.Name+" (api key)")
						ctx = withActiveOrg(ctx, k.OrgID)
						ctx = context.WithValue(ctx, ctxKeyMemberships, []domain.Membership{{
							OrgID: k.OrgID, UserID: uid, Role: "admin", Source: "api_key",
						}})
						_ = meta.TouchAPIKey(ctx, k.OrgID, k.ID, time.Now().UTC())
					}
				}
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// IsAPIKeyPrincipal reports whether the request was authenticated by a kops_
// bearer token rather than a human session. Some routes are human-only: a
// leaked CI key must not be able to add a member or mint a successor.
func IsAPIKeyPrincipal(ctx context.Context) bool {
	ms, _ := MembershipsFromContext(ctx)
	for _, m := range ms {
		if m.Source == "api_key" {
			return true
		}
	}
	return false
}

// bearerToken extracts the token from an `Authorization: Bearer <tok>` header.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
		return strings.TrimSpace(h[len(p):])
	}
	return ""
}
