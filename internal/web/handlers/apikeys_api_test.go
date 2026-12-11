// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// fakeAPIKeysStore backs both the JSON API tests and the settings page
// tests in apikeys_test.go: it satisfies APIKeysStore (what both handlers
// need), ChromeMetaStore (so it can stand in for the page's full
// APIKeysMetaStore), and auth.MetaForAPIKey (so a test can drive a request
// through the real bearer-auth middleware).
type fakeAPIKeysStore struct {
	memberships []domain.Membership
	keys        map[domain.APIKeyID]domain.APIKey
}

func newFakeAPIKeysStore() *fakeAPIKeysStore {
	return &fakeAPIKeysStore{keys: map[domain.APIKeyID]domain.APIKey{}}
}

func (f *fakeAPIKeysStore) ListMembershipsForOrg(context.Context, domain.OrgID) ([]domain.Membership, error) {
	return f.memberships, nil
}

func (f *fakeAPIKeysStore) ListAPIKeys(_ context.Context, org domain.OrgID) ([]domain.APIKey, error) {
	var out []domain.APIKey
	for _, k := range f.keys {
		if k.OrgID == org && k.RevokedAt == nil {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeAPIKeysStore) CreateAPIKey(_ context.Context, k *domain.APIKey) error {
	f.keys[k.ID] = *k
	return nil
}

func (f *fakeAPIKeysStore) RevokeAPIKey(_ context.Context, org domain.OrgID, id domain.APIKeyID, at time.Time) error {
	k, ok := f.keys[id]
	if !ok || k.OrgID != org {
		return nil // mirrors the real store: an unmatched WHERE updates 0 rows, no error
	}
	at = at.UTC()
	k.RevokedAt = &at
	f.keys[id] = k
	return nil
}

// LookupAPIKeyByHash / TouchAPIKey satisfy auth.MetaForAPIKey.
func (f *fakeAPIKeysStore) LookupAPIKeyByHash(_ context.Context, hash string) (*domain.APIKey, error) {
	for _, k := range f.keys {
		if k.Hash == hash && k.RevokedAt == nil {
			cp := k
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (f *fakeAPIKeysStore) TouchAPIKey(context.Context, domain.OrgID, domain.APIKeyID, time.Time) error {
	return nil
}

// ListProjects / GetMemberProjectScope satisfy ChromeMetaStore, so this fake
// also stands in for the page handler's APIKeysMetaStore in apikeys_test.go.
func (f *fakeAPIKeysStore) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return nil, nil
}

func (f *fakeAPIKeysStore) GetMemberProjectScope(context.Context, domain.OrgID, domain.UserID) ([]domain.ProjectID, error) {
	return nil, nil
}

func (f *fakeAPIKeysStore) ListOrgsForUser(context.Context, domain.UserID) ([]domain.OrgMembership, error) {
	return nil, nil
}

func (f *fakeAPIKeysStore) CountInstanceErrorsSince(context.Context, time.Time, time.Time) (int, error) {
	return 0, nil
}

func apiKeysTestCtx(uid domain.UserID, org domain.OrgID) context.Context {
	ctx := auth.WithUserForTest(context.Background(), uid)
	return auth.WithActiveOrgForTest(ctx, org)
}

func TestAPIKeysAPI_Create_AdminOK(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	api := NewAPIKeysAPI(store)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/apikeys", strings.NewReader(`{"name":"github-ci"}`)).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"token":"kops_`) {
		t.Errorf("response missing plaintext token: %s", rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if len(store.keys) != 1 {
		t.Fatalf("want 1 key persisted, got %d", len(store.keys))
	}
}

func TestAPIKeysAPI_Create_NameTooLong(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	api := NewAPIKeysAPI(store)

	name := strings.Repeat("x", apiKeyNameMaxLen+1)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apikeys", strings.NewReader(`{"name":"`+name+`"}`)).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if len(store.keys) != 0 {
		t.Error("an over-long name still minted a key")
	}
}

// TestAPIKeysAPI_Create_NameControlCharacter guards against a name like
// "a\x1b]0;pwn\x07\nFAKE\tROW" landing raw in the settings page or a
// terminal (forged rows, ANSI tricks) the same way agent key names are
// guarded in internal/domain.NewAgentKey.
func TestAPIKeysAPI_Create_NameControlCharacter(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	api := NewAPIKeysAPI(store)

	body, err := json.Marshal(map[string]string{"name": "a\x1b]0;pwn\x07\nFAKE\tROW"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apikeys", bytes.NewReader(body)).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if len(store.keys) != 0 {
		t.Error("a name with control characters still minted a key")
	}
}

func TestAPIKeysAPI_Delete_AdminOK(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	store.keys["ak_1"] = domain.APIKey{ID: "ak_1", OrgID: "org_1", Name: "ci", Hash: "h"}
	api := NewAPIKeysAPI(store)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/apikeys/ak_1", nil).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	req.SetPathValue("id", "ak_1")
	rec := httptest.NewRecorder()
	api.Delete(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	if store.keys["ak_1"].RevokedAt == nil {
		t.Error("key should be revoked")
	}
}

func TestMintAPIKey_TrimsAndDefaultsName(t *testing.T) {
	plaintext, key := mintAPIKey("org_1", "  ")
	if key.Name != "api key" {
		t.Errorf("blank name should default to \"api key\", got %q", key.Name)
	}
	if !strings.HasPrefix(plaintext, "kops_") {
		t.Errorf("plaintext should start with kops_, got %q", plaintext)
	}
	if key.Prefix != plaintext[:13] {
		t.Errorf("prefix = %q, want first 13 chars of %q", key.Prefix, plaintext)
	}
	if !strings.HasPrefix(string(key.ID), "ak_") {
		t.Errorf("id should start with ak_, got %q", key.ID)
	}
	if key.Hash != domain.HashAPIKey(plaintext) {
		t.Error("hash does not match HashAPIKey(plaintext)")
	}
	if key.OrgID != "org_1" {
		t.Errorf("org = %q, want org_1", key.OrgID)
	}

	_, key2 := mintAPIKey("org_1", "  laptop  ")
	if key2.Name != "laptop" {
		t.Errorf("name should be trimmed, got %q", key2.Name)
	}
}
