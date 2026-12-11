// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// apiKeyNameMaxLen bounds the display name a mint request may set — long
// enough for anything a human would type ("laptop cli", "github actions ci"),
// short enough that a script cannot wedge an unbounded string into the list
// on the settings page.
const apiKeyNameMaxLen = 100

// APIKeysStore is the narrow subset both the JSON API and the settings page
// need: mint, list, revoke, and the membership lookup the owner/admin gate
// runs against.
type APIKeysStore interface {
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
	ListAPIKeys(ctx context.Context, orgID domain.OrgID) ([]domain.APIKey, error)
	CreateAPIKey(ctx context.Context, k *domain.APIKey) error
	RevokeAPIKey(ctx context.Context, orgID domain.OrgID, id domain.APIKeyID, at time.Time) error
}

// APIKeysAPI manages machine-to-machine API keys (session-authenticated; a
// human mints keys in the dashboard, the `kissops-cli` then authenticates
// with them).
//
// Every endpoint is owner/admin only, and a `kops_` principal is refused
// whatever its rank — but neither check lives here. internal/app/authz.go
// gates all three routes at domain.RoleAdmin in routeRoles, and lists
// /api/v1/apikeys in humanOnlyPrefixes, so denyAPIKeyPrincipal rejects an API
// key before this handler runs: a key can never mint or revoke a successor.
type APIKeysAPI struct{ meta APIKeysStore }

func NewAPIKeysAPI(meta APIKeysStore) *APIKeysAPI { return &APIKeysAPI{meta: meta} }

type apiKeyJSON struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Prefix     string  `json:"prefix"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt *string `json:"last_used_at,omitempty"`
}

func toAPIKeyJSON(k domain.APIKey) apiKeyJSON {
	j := apiKeyJSON{ID: string(k.ID), Name: k.Name, Prefix: k.Prefix, CreatedAt: k.CreatedAt.Format(time.RFC3339)}
	if k.LastUsedAt != nil {
		s := k.LastUsedAt.Format(time.RFC3339)
		j.LastUsedAt = &s
	}
	return j
}

func (a *APIKeysAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	keys, err := a.meta.ListAPIKeys(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]apiKeyJSON, 0, len(keys))
	for _, k := range keys {
		out = append(out, toAPIKeyJSON(k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"api_keys": out})
}

// mintAPIKey builds a new, unpersisted API key for org: a plaintext token
// ("kops_" + 24 random bytes, base64url), a display prefix (its first 13
// characters — enough to recognise a key in a list, not enough to
// reconstruct it), an "ak_" id, and the SHA-256 hash that is what actually
// gets stored. name is expected to already be trimmed and length-checked by
// the caller; an empty name defaults to "api key". Shared by the JSON API and
// the settings page so the two mint identically.
func mintAPIKey(org domain.OrgID, name string) (plaintext string, key *domain.APIKey) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "api key"
	}
	plaintext = "kops_" + randID(24)
	prefix := plaintext
	if len(prefix) > 13 {
		prefix = prefix[:13]
	}
	key = &domain.APIKey{
		ID:        domain.APIKeyID("ak_" + randID(12)),
		OrgID:     org,
		Name:      name,
		Prefix:    prefix,
		Hash:      domain.HashAPIKey(plaintext),
		CreatedAt: time.Now().UTC(),
	}
	return plaintext, key
}

// Create mints a key and returns the plaintext token exactly once. The hash is
// stored; the plaintext is never recoverable afterwards.
func (a *APIKeysAPI) Create(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	name := strings.TrimSpace(req.Name)
	if len(name) > apiKeyNameMaxLen {
		writeJSONError(w, http.StatusBadRequest, "name too long: max "+strconv.Itoa(apiKeyNameMaxLen)+" characters")
		return
	}
	if hasControlRune(name) {
		writeJSONError(w, http.StatusBadRequest, "name must not contain control characters")
		return
	}

	plaintext, key := mintAPIKey(orgID, req.Name)
	if err := a.meta.CreateAPIKey(r.Context(), key); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"api_key": toAPIKeyJSON(*key),
		"token":   plaintext, // shown ONCE
	})
}

// hasControlRune reports whether name contains a Unicode control character
// (an escape sequence, a stray newline or tab, DEL, ...): the same rule
// internal/domain.NewAgentKey applies to agent key names, so a forged name
// cannot land raw in the settings page or a terminal.
func hasControlRune(name string) bool {
	for _, r := range name {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (a *APIKeysAPI) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	id := r.PathValue("id")
	if err := a.meta.RevokeAPIKey(r.Context(), orgID, domain.APIKeyID(id), time.Now().UTC()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
