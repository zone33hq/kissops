// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type StatusAdminHandler struct {
	meta   domain.MetaStore
	status domain.StatusStore
	tmpl   map[string]*template.Template
}

func NewStatusAdminHandler(meta domain.MetaStore, status domain.StatusStore, tmpl map[string]*template.Template) *StatusAdminHandler {
	return &StatusAdminHandler{meta: meta, status: status, tmpl: tmpl}
}

// adminComponentRow is what the admin template sees per component: the
// resolved status, the live signal alongside it, the linked monitor (if any),
// and a flag indicating manual override is active so the UI can show the
// "clear override" affordance.
type adminComponentRow struct {
	domain.StatusComponent
	ResolvedStatus string
	ResolvedLabel  string
	ResolvedClass  string
	Live           domain.LiveSignal
	LiveLabel      string
	LiveClass      string
	Monitor        *domain.PingMonitor
	OverrideActive bool
}

type adminPageView struct {
	Project    *domain.Project
	Page       *domain.StatusPage
	Components []adminComponentRow
	Monitors   []domain.PingMonitor // candidates for the "link a monitor" picker
	UserID     domain.UserID
	UserEmail  string
	OrgID      domain.OrgID
	PublicURL  string
}

// Show renders the admin overview at /projects/{id}/status. Lazily creates
// the status_pages row for the project if one doesn't exist yet, so the first
// visit lights up the UI without an extra "Create status page" step.
func (h *StatusAdminHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	projectID := domain.ProjectID(r.PathValue("id"))
	project, err := h.meta.GetProject(r.Context(), orgID, projectID)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	page, err := h.status.GetStatusPageByProject(r.Context(), orgID, projectID)
	if errors.Is(err, domain.ErrNotFound) {
		page = &domain.StatusPage{
			ID:        domain.StatusPageID("sp_" + randID(12)),
			OrgID:     orgID,
			ProjectID: projectID,
			Slug:      uniqueSlug(r, h.status, orgID, project.Slug),
			Name:      project.Name + " Status",
			// The capability. Minted here so a page has a working public URL
			// from the moment it exists.
			PublicToken: domain.NewPublicToken(),
		}
		if err := h.status.CreateStatusPage(r.Context(), page); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	} else if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}

	comps, _ := h.status.ListComponents(r.Context(), page.OrgID, page.ID)
	now := time.Now().UTC()
	rows := make([]adminComponentRow, 0, len(comps))
	for _, c := range comps {
		row := adminComponentRow{StatusComponent: c}
		if c.MonitorID != "" {
			if m, err := h.meta.GetPingMonitor(r.Context(), orgID, c.MonitorID); err == nil {
				row.Monitor = m
			}
		}
		row.Live, _ = h.status.LiveSignalForComponent(r.Context(), &c, now)
		row.LiveLabel = statusLabel(row.Live.Status)
		row.LiveClass = statusCSS(row.Live.Status)

		if c.StatusMode == domain.StatusModeManual {
			row.ResolvedStatus = c.CurrentStatus
			row.OverrideActive = true
		} else if row.Live.Status != "" && row.Live.Status != "unknown" {
			row.ResolvedStatus = row.Live.Status
		} else {
			row.ResolvedStatus = c.CurrentStatus
		}
		row.ResolvedLabel = statusLabel(row.ResolvedStatus)
		row.ResolvedClass = statusCSS(row.ResolvedStatus)
		rows = append(rows, row)
	}

	monitors, _ := h.meta.ListPingMonitorsForProject(r.Context(), orgID, projectID)

	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	host := "http://localhost:8080"
	if r.Host != "" {
		scheme := publicScheme(r)
		host = scheme + "://" + r.Host
	}
	view := adminPageView{
		Project:    project,
		Page:       page,
		Components: rows,
		Monitors:   monitors,
		UserID:     uid,
		UserEmail:  email,
		OrgID:      orgID,
		PublicURL:  host + "/status/" + page.Slug + "-" + page.PublicToken,
	}

	tmpl, ok := h.tmpl["status_admin"]
	if !ok {
		http.Error(w, "template not found: status_admin", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := MergeChrome(r.Context(), map[string]any{
		"User":      view.UserID,
		"UserEmail": view.UserEmail,
		"OrgID":     view.OrgID,
		"View":      view,
	})
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

// SaveSettings handles the page-level form (slug, name, description, public toggle, branding).
func (h *StatusAdminHandler) SaveSettings(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := domain.ProjectID(r.PathValue("id"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	page, err := h.status.GetStatusPageByProject(r.Context(), orgID, projectID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if v := r.FormValue("slug"); v != "" && v != page.Slug {
		// Checked rather than trusted: this used to write straight through and
		// fail at the unique index instead, which surfaced as a 500.
		taken, err := h.status.SlugTakenInOrg(r.Context(), orgID, v, page.ID)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if taken {
			http.Error(w, "that slug is already used by another status page in this organisation", 400)
			return
		}
		page.Slug = v
	}
	if v := r.FormValue("name"); v != "" {
		page.Name = v
	}
	page.Description = r.FormValue("description")
	page.PublicEnabled = r.FormValue("public_enabled") == "on"
	// The public page's Content-Security-Policy loads images from itself and
	// from https only: an http:// logo would silently not show.
	logo := strings.TrimSpace(r.FormValue("brand_logo_url"))
	if logo != "" && !strings.HasPrefix(logo, "https://") && !strings.HasPrefix(logo, "/") {
		http.Error(w, "the logo URL must start with https:// (the public page refuses http images)", 400)
		return
	}
	page.BrandLogoURL = logo
	page.BrandColor = r.FormValue("brand_color")
	if err := h.status.UpdateStatusPage(r.Context(), page); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/projects/"+string(projectID)+"/status", http.StatusSeeOther)
}

// RegenerateLink mints a fresh capability for the page.
//
// Destructive in a way that is easy to underestimate: every URL already shared
// — pinned in a customer's Slack, printed in a runbook — stops working the
// instant this returns. The template puts it behind a confirm for that reason.
func (h *StatusAdminHandler) RegenerateLink(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := domain.ProjectID(r.PathValue("id"))
	page, err := h.status.GetStatusPageByProject(r.Context(), orgID, projectID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if _, err := h.status.RegeneratePublicToken(r.Context(), orgID, page.ID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/projects/"+string(projectID)+"/status", http.StatusSeeOther)
}

// CreateComponent appends a component to the page.
func (h *StatusAdminHandler) CreateComponent(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := domain.ProjectID(r.PathValue("id"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	page, err := h.status.GetStatusPageByProject(r.Context(), orgID, projectID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	existing, _ := h.status.ListComponents(r.Context(), page.OrgID, page.ID)
	c := &domain.StatusComponent{
		ID:           domain.StatusComponentID("sc_" + randID(12)),
		OrgID:        page.OrgID,
		StatusPageID: page.ID,
		Name:         r.FormValue("name"),
		Description:  r.FormValue("description"),
		Position:     len(existing),
		MonitorID:    domain.PingMonitorID(r.FormValue("monitor_id")), // empty string = manual-only
		StatusMode:   domain.StatusModeAuto,
	}
	if c.Name == "" {
		http.Error(w, "name required", 400)
		return
	}
	if err := h.status.CreateComponent(r.Context(), c); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/projects/"+string(projectID)+"/status", http.StatusSeeOther)
}

// SetComponentStatus pins a component to a manual status, switching it into
// status_mode=manual. The "auto" pseudo-status switches it back to auto.
func (h *StatusAdminHandler) SetComponentStatus(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := domain.ProjectID(r.PathValue("id"))
	componentID := domain.StatusComponentID(r.PathValue("component_id"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	page, err := h.status.GetStatusPageByProject(r.Context(), orgID, projectID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	c, err := h.status.GetComponent(r.Context(), page.OrgID, page.ID, componentID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	wanted := r.FormValue("status")
	uid, _ := auth.UserFromContext(r.Context())
	if wanted == "auto" {
		c.StatusMode = domain.StatusModeAuto
		c.CurrentStatusSource = "auto"
	} else if validComponentStatus(wanted) {
		c.StatusMode = domain.StatusModeManual
		c.CurrentStatus = wanted
		c.CurrentStatusSource = string(uid)
	} else {
		http.Error(w, "invalid status", 400)
		return
	}
	c.CurrentStatusSetAt = time.Now().UTC()
	if err := h.status.UpdateComponent(r.Context(), c); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/projects/"+string(projectID)+"/status", http.StatusSeeOther)
}

// DeleteComponent removes a component from the page.
func (h *StatusAdminHandler) DeleteComponent(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := domain.ProjectID(r.PathValue("id"))
	componentID := domain.StatusComponentID(r.PathValue("component_id"))
	page, err := h.status.GetStatusPageByProject(r.Context(), orgID, projectID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := h.status.DeleteComponent(r.Context(), page.OrgID, page.ID, componentID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/projects/"+string(projectID)+"/status", http.StatusSeeOther)
}

func validComponentStatus(s string) bool {
	switch s {
	case domain.StatusOperational, domain.StatusDegraded,
		domain.StatusPartialOutage, domain.StatusMajorOutage,
		domain.StatusUnderMaintenance:
		return true
	}
	return false
}

// uniqueSlug picks a slug not already used IN THIS ORG. It tries the project's
// own slug first, then appends a short random suffix on collision.
//
// It used to ask GetStatusPageBySlug, which was install-wide and ran on the
// privileged pool — so one org could test whether another had taken a name.
// Slug uniqueness is per-org now that the token carries the page's identity,
// and the question is asked inside the tenant boundary.
//
// No retry loop: randID is 4 characters of base64 on top of a slug that is
// already unique-ish, and a second collision inside one org is not a case worth
// code.
func uniqueSlug(r *http.Request, store domain.StatusStore, orgID domain.OrgID, base string) string {
	if base == "" {
		base = "status"
	}
	taken, err := store.SlugTakenInOrg(r.Context(), orgID, base, "")
	if err == nil && !taken {
		return base
	}
	return base + "-" + randID(4)
}
