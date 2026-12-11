// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"errors"
	"html/template"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/plan"
)

type AlertsHandler struct {
	meta domain.MetaStore
	tmpl map[string]*template.Template
}

func NewAlertsHandler(meta domain.MetaStore, tmpl map[string]*template.Template) *AlertsHandler {
	return &AlertsHandler{meta: meta, tmpl: tmpl}
}

func (h *AlertsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "open"
	}
	scope := r.URL.Query().Get("scope")
	currentPID := CurrentProjectIDFromContext(r.Context())
	scoped := scope != "global" && currentPID != ""
	var (
		alerts []domain.Alert
		err    error
	)
	org, _ := h.meta.GetOrg(r.Context(), orgID)
	sinceDays := plan.MaxHistoryDays(org)
	if scoped {
		alerts, err = h.meta.ListAlertsForProject(r.Context(), orgID, currentPID, status, sinceDays, 200)
	} else {
		alerts, err = h.meta.ListAlerts(r.Context(), orgID, status, sinceDays, 200)
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// ?scope=global is the one place a project-scoped member can still reach an
	// org-wide query, since it deliberately ignores the current project. Drop
	// what they may not see.
	alerts = KeepAllowedProjects(r.Context(), alerts, func(a domain.Alert) domain.ProjectID { return a.ProjectID })

	// Build assignee dropdown options and an email lookup map for the list view's
	// initials avatars. Both come from the same membership scan; doing it once
	// here avoids the per-row N+1.
	opts, _ := orgAssigneeOptions(r, h.meta, orgID)
	emails := make(map[string]string, len(opts))
	for _, o := range opts {
		emails[string(o.UserID)] = o.Email
	}

	projects, _ := h.meta.ListProjects(r.Context(), orgID)

	data := map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Alerts":    alerts,
		"Status":    status,
		// ProjectView is page-local: whether *this* list query landed scoped
		// to the current project (RBAC-scoped member, or an unscoped member
		// who hasn't flipped the page's own ?scope=global toggle). It is
		// distinct from the chrome "Scoped" flag MergeChrome sets below —
		// that one is the RBAC fact (can this member see other projects at
		// all) and never changes with ?scope=global.
		"ProjectView":       scoped,
		"Scope":             scope,
		"AssigneeOpts":      opts,
		"AssigneeEmails":    emails,
		"ProjectSlugs":      ProjectSlugs(projects),
		"CanBulkAction":     plan.CanBulkAction(org),
		"HistoryWindowDays": sinceDays, // 0 = unlimited
	}
	tmpl, ok2 := h.tmpl["alerts_list"]
	if !ok2 {
		http.Error(w, "template not found: alerts_list", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func (h *AlertsHandler) Ack(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	now := time.Now().UTC()
	if err := h.meta.AckAlert(r.Context(), orgID, domain.AlertID(id), uid, now); err != nil {
		if errors.Is(err, domain.ErrAlertAlreadyTransitioned) {
			http.Redirect(w, r, "/alerts/"+id, http.StatusSeeOther)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	_ = h.meta.RecordTimeline(r.Context(), domain.AlertID(id), orgID, domain.TimelineKindAcked, &uid, nil, "", now)
	http.Redirect(w, r, "/alerts", http.StatusSeeOther)
}

func (h *AlertsHandler) Resolve(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	now := time.Now().UTC()
	if err := h.meta.ResolveAlert(r.Context(), orgID, domain.AlertID(id), &uid, now, "manual"); err != nil {
		if errors.Is(err, domain.ErrAlertAlreadyTransitioned) {
			http.Redirect(w, r, "/alerts/"+id, http.StatusSeeOther)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	_ = h.meta.RecordTimeline(r.Context(), domain.AlertID(id), orgID, domain.TimelineKindResolved, &uid, nil, "manual", now)
	http.Redirect(w, r, "/alerts", http.StatusSeeOther)
}
