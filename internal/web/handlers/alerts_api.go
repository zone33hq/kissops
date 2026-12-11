// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type AlertsAPI struct{ meta domain.MetaStore }

func NewAlertsAPI(meta domain.MetaStore) *AlertsAPI { return &AlertsAPI{meta: meta} }

func (a *AlertsAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "any"
	}
	list, err := a.meta.ListAlerts(r.Context(), orgID, status, 0, 200)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	list = KeepAllowedProjects(r.Context(), list, func(a domain.Alert) domain.ProjectID { return a.ProjectID })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"alerts": list})
}

func (a *AlertsAPI) Ack(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	if err := a.meta.AckAlert(r.Context(), orgID, domain.AlertID(r.PathValue("id")), uid, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *AlertsAPI) Resolve(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	if err := a.meta.ResolveAlert(r.Context(), orgID, domain.AlertID(r.PathValue("id")), &uid, time.Now().UTC(), "manual"); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
