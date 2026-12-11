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

type fakeAPIKeyMeta struct{ key *domain.APIKey }

func (f *fakeAPIKeyMeta) LookupAPIKeyByHash(_ context.Context, hash string) (*domain.APIKey, error) {
	if f.key != nil && f.key.Hash == hash {
		return f.key, nil
	}
	return nil, domain.ErrNotFound
}
func (f *fakeAPIKeyMeta) TouchAPIKey(context.Context, domain.OrgID, domain.APIKeyID, time.Time) error {
	return nil
}

func TestAPIKeyMiddleware(t *testing.T) {
	plaintext := "kops_abc123"
	meta := &fakeAPIKeyMeta{key: &domain.APIKey{
		ID: "ak_1", OrgID: "org_9", Name: "ci", Hash: domain.HashAPIKey(plaintext),
	}}

	var gotOrg domain.OrgID
	var gotUser bool
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotOrg, _ = ActiveOrgFromContext(r.Context())
		_, gotUser = UserFromContext(r.Context())
	})
	h := APIKeyMiddleware(meta)(next)

	// Valid bearer token → org + user hydrated.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	req.Header.Set("Authorization", "Bearer "+plaintext)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotOrg != "org_9" || !gotUser {
		t.Fatalf("valid key: gotOrg=%q gotUser=%v", gotOrg, gotUser)
	}

	// No bearer → no context set (anonymous passes through).
	gotOrg, gotUser = "", false
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil))
	if gotOrg != "" || gotUser {
		t.Fatalf("no key: expected empty context, gotOrg=%q gotUser=%v", gotOrg, gotUser)
	}

	// Unknown token → no context set.
	gotOrg, gotUser = "", false
	bad := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	bad.Header.Set("Authorization", "Bearer kops_unknown")
	h.ServeHTTP(httptest.NewRecorder(), bad)
	if gotOrg != "" || gotUser {
		t.Fatalf("unknown key: expected empty context, gotOrg=%q gotUser=%v", gotOrg, gotUser)
	}
}

func TestIsAPIKeyPrincipal(t *testing.T) {
	tests := []struct {
		name string
		ms   []domain.Membership
		want bool
	}{
		{"no memberships", nil, false},
		{"human membership only", []domain.Membership{{OrgID: "org_1", Role: "admin", Source: "session"}}, false},
		{"api_key membership", []domain.Membership{{OrgID: "org_1", Role: "admin", Source: "api_key"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ms != nil {
				ctx = context.WithValue(ctx, ctxKeyMemberships, tt.ms)
			}
			if got := IsAPIKeyPrincipal(ctx); got != tt.want {
				t.Fatalf("IsAPIKeyPrincipal() = %v, want %v", got, tt.want)
			}
		})
	}
}
