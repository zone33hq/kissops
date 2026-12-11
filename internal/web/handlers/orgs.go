// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// OrgsMetaStore is the narrow MetaStore subset the org switcher and
// self-serve org creation need.
type OrgsMetaStore interface {
	ListOrgsForUser(ctx context.Context, userID domain.UserID) ([]domain.OrgMembership, error)
	CountOrgsOwned(ctx context.Context, userID domain.UserID) (int, error)
	CountOrgsCreatedSince(ctx context.Context, userID domain.UserID, since time.Time) (int, error)
	CreateOrgWithOwner(ctx context.Context, o *domain.Org, ownerID domain.UserID, rp *domain.RetentionPolicy) error
}

// orgsPerUserPer24h and orgsOwnedMax are O9's abuse brake. Both share one
// message so the ceiling never says which one it hit.
const (
	orgsPerUserPer24h = 3
	orgsOwnedMax      = 10
)

// OrgsHandler serves the org switcher (POST /orgs/switch) and self-serve org
// creation (GET /orgs/new, POST /orgs). Every route it serves is SaaS-only
// (O1): server.go's requireSaaS 404s all three on a self-hosted instance
// before this handler ever runs.
type OrgsHandler struct {
	meta      OrgsMetaStore
	signer    *auth.Signer
	templates map[string]*template.Template
}

func NewOrgsHandler(meta OrgsMetaStore, signer *auth.Signer, templates map[string]*template.Template) *OrgsHandler {
	return &OrgsHandler{meta: meta, signer: signer, templates: templates}
}

// setActiveOrg writes the active_org cookie internal/auth/middleware.go:42
// reads. This handler is that cookie's first and only writer in the app.
func (h *OrgsHandler) setActiveOrg(w http.ResponseWriter, orgID domain.OrgID) {
	http.SetCookie(w, &http.Cookie{
		Name:     "active_org",
		Value:    h.signer.Sign(string(orgID)),
		Path:     "/",
		HttpOnly: true,
		Secure:   h.signer.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// Switch is POST /orgs/switch (form org_id). Validates membership, writes
// the active_org cookie, redirects to "/". A non-member target is 404 and
// the cookie is left untouched (O3).
func (h *OrgsHandler) Switch(w http.ResponseWriter, r *http.Request) {
	uid, ok := auth.UserFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	target := domain.OrgID(r.FormValue("org_id"))
	orgs, err := h.meta.ListOrgsForUser(r.Context(), uid)
	if err != nil {
		http.Error(w, "could not list your organisations", http.StatusInternalServerError)
		return
	}
	member := false
	for _, o := range orgs {
		if o.OrgID == target {
			member = true
			break
		}
	}
	if !member {
		http.NotFound(w, r)
		return
	}
	h.setActiveOrg(w, target)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// New is GET /orgs/new: one field, one button (O8).
func (h *OrgsHandler) New(w http.ResponseWriter, r *http.Request) {
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	h.render(w, r, "org_new", map[string]any{"User": uid, "UserEmail": email, "OrgID": orgID})
}

// Create is POST /orgs (form name). Validates the name (O10), enforces the
// O9 limits, creates org + owner membership + retention policy, sets the new
// org active, and lands on /projects/new with the first-run copy (O11).
func (h *OrgsHandler) Create(w http.ResponseWriter, r *http.Request) {
	uid, ok := auth.UserFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	fail := func(msg string) {
		email, _ := auth.UserEmailFromContext(r.Context())
		orgID, _ := auth.ActiveOrgFromContext(r.Context())
		h.render(w, r, "org_new", map[string]any{
			"User": uid, "UserEmail": email, "OrgID": orgID, "Error": msg, "Name": name,
		})
	}
	const nameErr = "Name must be 1 to 64 characters"
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 {
		fail(nameErr)
		return
	}
	if !utf8.ValidString(name) {
		fail(nameErr)
		return
	}
	for _, ch := range name {
		if unicode.IsControl(ch) {
			fail(nameErr)
			return
		}
	}

	now := time.Now().UTC()
	if n, err := h.meta.CountOrgsCreatedSince(r.Context(), uid, now.Add(-24*time.Hour)); err != nil {
		http.Error(w, "could not check your limits", http.StatusInternalServerError)
		return
	} else if n >= orgsPerUserPer24h {
		fail("Limit reached, contact support")
		return
	}
	if n, err := h.meta.CountOrgsOwned(r.Context(), uid); err != nil {
		http.Error(w, "could not check your limits", http.StatusInternalServerError)
		return
	} else if n >= orgsOwnedMax {
		fail("Limit reached, contact support")
		return
	}

	org := &domain.Org{ID: domain.OrgID("org_" + randID(12)), Name: name, Plan: "saas_starter", CreatedAt: now}
	rp := domain.DefaultSaaS(org.ID, now)
	if err := h.meta.CreateOrgWithOwner(r.Context(), org, uid, &rp); err != nil {
		slog.Error("orgs: create failed", "org_id", org.ID, "user_id", uid, "err", err)
		fail("Could not create organization, try again")
		return
	}

	h.setActiveOrg(w, org.ID)
	http.Redirect(w, r, "/projects/new?welcome=1", http.StatusSeeOther)
}

func (h *OrgsHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	tmpl, ok := h.templates[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", MergeChrome(r.Context(), data)); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}
