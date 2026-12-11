// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/digest"
	"github.com/zone33hq/kissops/internal/domain"
)

// DigestHandler renders the per-project weekly digest at
// GET /projects/{id}/digest. The handler is a thin wrapper around
// digest.Generate — it does context plumbing and template rendering and
// nothing else.
type DigestHandler struct {
	stores digest.Stores
	tmpl   map[string]*template.Template
}

// NewDigestHandler bundles the four stores digest.Generate needs into the
// digest.Stores value. Callers pass the *EventStore both as Errors and Events
// because the SQLite store implements both surfaces — we just need different
// methods exposed to the generator.
func NewDigestHandler(meta digest.MetaSurface, errors domain.ErrorStore, txs domain.TransactionStore, events digest.EventSurface, tmpl map[string]*template.Template) *DigestHandler {
	return &DigestHandler{
		stores: digest.Stores{Meta: meta, Errors: errors, Txs: txs, Events: events},
		tmpl:   tmpl,
	}
}

// Show handles GET /projects/{id}/digest. We let digest.Generate own all the
// "what's a signal" logic; this method is plumbing.
func (h *DigestHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	d, err := digest.Generate(r.Context(), h.stores, orgID, pid, time.Now().UTC())
	if err != nil {
		http.Error(w, "generate digest: "+err.Error(), http.StatusInternalServerError)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	data := map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Digest":    d,
	}
	tmpl, ok := h.tmpl["digest"]
	if !ok {
		http.Error(w, "template not found: digest", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}

// Ensure context is imported even if no other handler uses it through this
// file directly.
var _ = context.Background
