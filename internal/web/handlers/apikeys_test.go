// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestAPIKeysPage_ListsActiveKeys(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	store.keys["ak_1"] = domain.APIKey{
		ID: "ak_1", OrgID: "org_1", Name: "github-ci", Prefix: "kops_abcdefgh",
		CreatedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
	}
	// A revoked key must not appear: ListAPIKeys (and the real store) only
	// return active ones.
	revokedAt := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	store.keys["ak_2"] = domain.APIKey{
		ID: "ak_2", OrgID: "org_1", Name: "old-laptop", Prefix: "kops_zzzzzzzz",
		CreatedAt: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), RevokedAt: &revokedAt,
	}
	h := NewAPIKeysHandler(store, testTemplates(t))

	req := httptest.NewRequest(http.MethodGet, "/settings/apikeys", nil).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "github-ci") {
		t.Error("active key name not listed")
	}
	if !strings.Contains(body, "kops_abcdefgh") {
		t.Error("active key prefix not listed")
	}
	if !strings.Contains(body, "never") {
		t.Error(`a key with no LastUsedAt should show "never"`)
	}
	if strings.Contains(body, "old-laptop") {
		t.Error("a revoked key must not be listed")
	}
}

func TestAPIKeysPage_Create_ShowsPlaintextOnce(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	h := NewAPIKeysHandler(store, testTemplates(t))

	postReq := httptest.NewRequest(http.MethodPost, "/settings/apikeys", strings.NewReader("name=github-ci")).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Create(rec, postReq)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Copy it now") {
		t.Error("missing the shown-once warning")
	}

	// Anchor on the copy box's id rather than searching for "kops_" — the
	// page's own intro copy uses that literal as a code example, and a naive
	// search would match it instead of the actual minted token.
	marker := `id="kissops-new-key"`
	markerIdx := strings.Index(body, marker)
	if markerIdx < 0 {
		t.Fatal("copyable token box not found in response body")
	}
	rest := body[markerIdx+len(marker):]
	gt := strings.IndexByte(rest, '>')
	if gt < 0 {
		t.Fatal("malformed token box: no closing '>' found")
	}
	rest = rest[gt+1:]
	end := strings.IndexByte(rest, '<')
	if end < 0 {
		t.Fatal("could not find end of token in response body")
	}
	token := rest[:end]
	if !strings.HasPrefix(token, "kops_") || len(token) < 10 {
		t.Fatalf("suspicious token extracted: %q", token)
	}
	if len(store.keys) != 1 {
		t.Fatalf("want 1 key persisted, got %d", len(store.keys))
	}
	for _, k := range store.keys {
		if k.Hash != domain.HashAPIKey(token) {
			t.Error("shown token does not hash to the stored key's hash")
		}
	}

	// A following GET must not contain the plaintext anywhere.
	getReq := httptest.NewRequest(http.MethodGet, "/settings/apikeys", nil).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	getRec := httptest.NewRecorder()
	h.Show(getRec, getReq)
	if strings.Contains(getRec.Body.String(), token) {
		t.Error("plaintext token leaked into a subsequent GET")
	}
}

func TestAPIKeysPage_Revoke_Redirects(t *testing.T) {
	store := newFakeAPIKeysStore()
	store.memberships = []domain.Membership{{OrgID: "org_1", UserID: "u_admin", Role: domain.RoleAdmin}}
	store.keys["ak_1"] = domain.APIKey{ID: "ak_1", OrgID: "org_1", Name: "ci", Hash: "h"}
	h := NewAPIKeysHandler(store, testTemplates(t))

	req := httptest.NewRequest(http.MethodPost, "/settings/apikeys/ak_1/revoke", nil).
		WithContext(apiKeysTestCtx("u_admin", "org_1"))
	req.SetPathValue("id", "ak_1")
	rec := httptest.NewRecorder()
	h.Revoke(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/settings/apikeys" {
		t.Errorf("Location = %q, want /settings/apikeys", loc)
	}
	if store.keys["ak_1"].RevokedAt == nil {
		t.Error("key should be revoked")
	}
}
