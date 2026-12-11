// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// BackupSchedulesProjectStore is the narrow project-lookup subset the backup
// schedules JSON API needs.
type BackupSchedulesProjectStore interface {
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
}

// BackupSchedulesStore is the narrow domain.BackupStore subset the backup
// schedules JSON API needs.
type BackupSchedulesStore interface {
	UpsertSchedule(ctx context.Context, s *domain.BackupSchedule) error
	DeleteSchedule(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, source string) error
	ListSchedules(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.BackupSchedule, error)
}

// BackupSchedulesAPI exposes per-project backup schedules as JSON — the
// management sibling of the token-authed POST /v1/backup/schedule
// (internal/ingest/backup_schedule.go) and the HTML form at
// internal/web/handlers/backups.go. Same wire shape, session/API-key auth
// instead of an ingest token, so `kissops-cli apply` can reconcile schedules
// declared in kissops.yaml.
type BackupSchedulesAPI struct {
	meta    BackupSchedulesProjectStore
	backups BackupSchedulesStore
}

func NewBackupSchedulesAPI(meta BackupSchedulesProjectStore, backups BackupSchedulesStore) *BackupSchedulesAPI {
	return &BackupSchedulesAPI{meta: meta, backups: backups}
}

// backupScheduleJSON is the on-the-wire shape, shared by the list, put and
// ingest endpoints. Seconds, not Go duration strings, so a non-Go client
// (the CLI, a curl script) can build the body without parsing "1h30m".
type backupScheduleJSON struct {
	Source               string `json:"source"`
	ExpectedEverySeconds int64  `json:"expected_every_seconds"`
	GraceWindowSeconds   int64  `json:"grace_window_seconds"`
}

func backupScheduleToJSON(s domain.BackupSchedule) backupScheduleJSON {
	return backupScheduleJSON{
		Source:               s.Source,
		ExpectedEverySeconds: int64(s.ExpectedEvery / time.Second),
		GraceWindowSeconds:   int64(s.GraceWindow / time.Second),
	}
}

// getProject resolves and authorises the project named by the {id} path
// value. Every route on this API takes its project from the URL, and
// chromeMW already 404s a scoped member on an unknown/hidden project id —
// this is the handler-level check the convention in projects_api.go and
// monitors_api.go also does, belt-and-braces.
func (a *BackupSchedulesAPI) getProject(w http.ResponseWriter, r *http.Request) (domain.OrgID, domain.ProjectID, bool) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return "", "", false
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := a.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return "", "", false
	}
	if DenyHiddenProject(w, r.Context(), pid) {
		return "", "", false
	}
	return orgID, pid, true
}

// List: GET /api/v1/projects/{id}/backup-schedules
func (a *BackupSchedulesAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, pid, ok := a.getProject(w, r)
	if !ok {
		return
	}
	scheds, err := a.backups.ListSchedules(r.Context(), orgID, pid)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sort.Slice(scheds, func(i, j int) bool { return scheds[i].Source < scheds[j].Source })
	out := make([]backupScheduleJSON, 0, len(scheds))
	for _, s := range scheds {
		out = append(out, backupScheduleToJSON(s))
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": out})
}

type putBackupScheduleRequest struct {
	ExpectedEverySeconds int64 `json:"expected_every_seconds"`
	GraceWindowSeconds   int64 `json:"grace_window_seconds"`
}

// Put: PUT /api/v1/projects/{id}/backup-schedules/{source} — body
// {"expected_every_seconds","grace_window_seconds"}. Upserts unconditionally:
// no default rewrite like the ingest/HTML handlers apply to a missing or
// negative grace window — a reconciler needs what it sent to be exactly what
// gets stored, including a grace window of 0.
func (a *BackupSchedulesAPI) Put(w http.ResponseWriter, r *http.Request) {
	orgID, pid, ok := a.getProject(w, r)
	if !ok {
		return
	}
	source := strings.TrimSpace(r.PathValue("source"))
	if source == "" {
		writeJSONError(w, http.StatusBadRequest, "source is required")
		return
	}
	var req putBackupScheduleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.ExpectedEverySeconds <= 0 {
		writeJSONError(w, http.StatusBadRequest, "expected_every_seconds must be > 0")
		return
	}
	if req.GraceWindowSeconds < 0 {
		writeJSONError(w, http.StatusBadRequest, "grace_window_seconds must be >= 0")
		return
	}
	sc := &domain.BackupSchedule{
		OrgID:         orgID,
		ProjectID:     pid,
		Source:        source,
		ExpectedEvery: time.Duration(req.ExpectedEverySeconds) * time.Second,
		GraceWindow:   time.Duration(req.GraceWindowSeconds) * time.Second,
	}
	if err := a.backups.UpsertSchedule(r.Context(), sc); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedule": backupScheduleToJSON(*sc)})
}

// Delete: DELETE /api/v1/projects/{id}/backup-schedules/{source}.
func (a *BackupSchedulesAPI) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, pid, ok := a.getProject(w, r)
	if !ok {
		return
	}
	source := strings.TrimSpace(r.PathValue("source"))
	if err := a.backups.DeleteSchedule(r.Context(), orgID, pid, source); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
