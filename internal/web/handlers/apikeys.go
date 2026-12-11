// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// APIKeysMetaStore is the narrow subset the API keys settings page needs.
type APIKeysMetaStore interface {
	ChromeMetaStore
	APIKeysStore
}

// APIKeysHandler renders and manages the org's `kissops-cli` / CI API keys.
//
// Today there is no way to obtain a first key at all: the JSON endpoint this
// page shares with the `kissops-cli` (POST /api/v1/apikeys) had no role
// check, so any member — even a viewer — could mint a key with owner/admin
// access to the whole org, and there was no screen to do it from deliberately.
// This is the screen, gated the same way retention is: internal/app/authz.go
// gates GET and both POSTs at domain.RoleAdmin in routeRoles, so a responder
// is refused before the handler runs, and chrome.go's deniedOrgSurface 404s
// every /settings/ path for a non-manager on top of that.
type APIKeysHandler struct {
	meta APIKeysMetaStore
	tmpl map[string]*template.Template
}

func NewAPIKeysHandler(meta APIKeysMetaStore, tmpl map[string]*template.Template) *APIKeysHandler {
	return &APIKeysHandler{meta: meta, tmpl: tmpl}
}

func (h *APIKeysHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	keys, err := h.meta.ListAPIKeys(r.Context(), orgID)
	if err != nil {
		http.Error(w, "list keys: "+err.Error(), http.StatusInternalServerError)
		return
	}
	h.render(w, r, map[string]any{
		"OrgID":   orgID,
		"Keys":    keys,
		"BaseURL": publicBaseURLOrLocal(r),
	})
}

// Create mints a key and renders the page directly — no redirect, because a
// redirect would need to carry the plaintext in a URL or a flash cookie, and
// the plaintext must never land in either. It is shown exactly once, in this
// one response body, and Cache-Control: no-store keeps a shared or browser
// cache from holding onto it.
func (h *APIKeysHandler) Create(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := r.FormValue("name")
	if len(strings.TrimSpace(name)) > apiKeyNameMaxLen {
		http.Error(w, "name too long: max "+strconv.Itoa(apiKeyNameMaxLen)+" characters", http.StatusBadRequest)
		return
	}

	plaintext, key := mintAPIKey(orgID, name)
	if err := h.meta.CreateAPIKey(r.Context(), key); err != nil {
		http.Error(w, "create: "+err.Error(), http.StatusInternalServerError)
		return
	}

	keys, err := h.meta.ListAPIKeys(r.Context(), orgID)
	if err != nil {
		http.Error(w, "list keys: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, map[string]any{
		"OrgID":        orgID,
		"Keys":         keys,
		"BaseURL":      publicBaseURLOrLocal(r),
		"NewPlaintext": plaintext,
		"NewKeyName":   key.Name,
	})
}

func (h *APIKeysHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	id := domain.APIKeyID(r.PathValue("id"))
	if err := h.meta.RevokeAPIKey(r.Context(), orgID, id, time.Now().UTC()); err != nil {
		http.Error(w, "revoke: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings/apikeys", http.StatusSeeOther)
}

// publicBaseURLOrLocal mirrors the hosts/backups/monitors pages' fallback:
// PublicBaseURL needs r.Host, which is empty on some synthetic test requests.
func publicBaseURLOrLocal(r *http.Request) string {
	if r.Host == "" {
		return "http://localhost:8080"
	}
	return PublicBaseURL(r)
}

func (h *APIKeysHandler) render(w http.ResponseWriter, r *http.Request, data map[string]any) {
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	data["User"] = uid
	data["UserEmail"] = email
	tmpl, ok := h.tmpl["apikeys"]
	if !ok {
		http.Error(w, "template not found: apikeys", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", MergeChrome(r.Context(), data)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
