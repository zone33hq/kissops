// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type BackupsMetaStore interface {
	ChromeMetaStore
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	ListIngestTokens(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.IngestToken, error)
}

type BackupsHandler struct {
	meta    BackupsMetaStore
	backups domain.BackupStore
	tmpl    map[string]*template.Template
}

func NewBackupsHandler(meta BackupsMetaStore, backups domain.BackupStore, tmpl map[string]*template.Template) *BackupsHandler {
	return &BackupsHandler{meta: meta, backups: backups, tmpl: tmpl}
}

// List renders /backups?project=<id>.
func (h *BackupsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	pid := CurrentProjectIDFromContext(r.Context())
	if pid == "" {
		pid = domain.ProjectID(r.URL.Query().Get("project"))
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	var (
		summaries []domain.BackupSourceSummary
		reports   []domain.BackupReport
		token     string
	)
	if pid != "" {
		summaries, _ = h.backups.SummariseSources(r.Context(), orgID, pid, time.Now().UTC())
		reports, _ = h.backups.ListReports(r.Context(), orgID, pid, time.Time{}, time.Time{}, 100)
		tokens, _ := h.meta.ListIngestTokens(r.Context(), orgID, pid)
		if tok := domain.ActiveServerToken(tokens); tok != nil {
			token = tok.Token
		}
	}

	host := "http://localhost:8080"
	if r.Host != "" {
		host = PublicBaseURL(r)
	}
	data := map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Host":      host,
		"Token":     token,
		"Summaries": summaries,
		"Reports":   reports,
	}
	tmpl, ok := h.tmpl["backups_list"]
	if !ok {
		http.Error(w, "template not found: backups_list", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// SaveSchedule handles POST /backups/schedules.
// Form: source, expected_every_seconds, grace_window_seconds.
func (h *BackupsHandler) SaveSchedule(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	pid := CurrentProjectIDFromContext(r.Context())
	if pid == "" {
		pid = domain.ProjectID(r.FormValue("project_id"))
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	source := r.FormValue("source")
	if source == "" {
		http.Error(w, "source required", http.StatusBadRequest)
		return
	}
	every, _ := strconv.Atoi(r.FormValue("expected_every_seconds"))
	if every <= 0 {
		every = 86400
	}
	grace, _ := strconv.Atoi(r.FormValue("grace_window_seconds"))
	if grace < 0 {
		grace = 3600
	}
	sc := &domain.BackupSchedule{
		OrgID: orgID, ProjectID: pid, Source: source,
		ExpectedEvery: time.Duration(every) * time.Second,
		GraceWindow:   time.Duration(grace) * time.Second,
	}
	if err := h.backups.UpsertSchedule(r.Context(), sc); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/backups?project="+string(pid), http.StatusSeeOther)
}

// DeleteSchedule handles POST /backups/schedules/{source}/delete.
func (h *BackupsHandler) DeleteSchedule(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	pid := CurrentProjectIDFromContext(r.Context())
	src := r.PathValue("source")
	if err := h.backups.DeleteSchedule(r.Context(), orgID, pid, src); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/backups?project="+string(pid), http.StatusSeeOther)
}
