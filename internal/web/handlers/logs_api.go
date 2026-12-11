// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/plan"
)

// LogsAPI exposes log search and context operations as JSON.
type LogsAPI struct {
	events domain.LogStore
	// arch is nil when cold search is unavailable; ArchiveLogs refuses
	// instead of erroring when it is.
	arch *LogsArchiveDeps
}

func NewLogsAPI(events domain.LogStore) *LogsAPI { return &LogsAPI{events: events} }

// WithArchive enables cold search on the handler.
func (a *LogsAPI) WithArchive(d *LogsArchiveDeps) *LogsAPI {
	a.arch = d
	return a
}

// ListLogs handles GET /api/v1/logs
// Query params: project, q, level, category, since (e.g. 15m), limit
func (a *LogsAPI) ListLogs(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	q := domain.LogQuery{
		OrgID:     orgID,
		ProjectID: domain.ProjectID(r.URL.Query().Get("project")),
		Search:    r.URL.Query().Get("q"),
		Level:     r.URL.Query().Get("level"),
		Category:  r.URL.Query().Get("category"),
	}
	if s := r.URL.Query().Get("since"); s != "" {
		if dur, err := parseSinceWindow(s); err == nil {
			q.Since = time.Now().UTC().Add(-dur)
		}
	}
	if n, _ := strconv.Atoi(r.URL.Query().Get("limit")); n > 0 {
		q.Limit = n
	}
	logs, err := a.events.SearchLogs(r.Context(), q)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"logs": logs})
}

// ContextLogs handles GET /api/v1/logs/context
// Query params: project, source, ts (RFC3339Nano)
func (a *LogsAPI) ContextLogs(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	around, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("ts"))
	if err != nil {
		http.Error(w, "bad ts", 400)
		return
	}
	q := domain.ContextQuery{
		OrgID:     orgID,
		ProjectID: domain.ProjectID(r.URL.Query().Get("project")),
		Source:    r.URL.Query().Get("source"),
		Around:    around,
		Before:    20,
		After:     20,
	}
	rows, err := a.events.ContextLogs(r.Context(), q)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"logs": rows})
}

func parseAPIArchiveWindow(q url.Values) (time.Time, time.Time, error) {
	since, err := time.Parse(time.RFC3339, q.Get("from"))
	if err != nil {
		return time.Time{}, time.Time{}, errors.New("from must be RFC3339")
	}
	until, err := time.Parse(time.RFC3339, q.Get("to"))
	if err != nil {
		return time.Time{}, time.Time{}, errors.New("to must be RFC3339")
	}
	since, until = since.UTC(), until.UTC()
	if !until.After(since) {
		return time.Time{}, time.Time{}, errors.New("to must be after from")
	}
	since, _ = clampArchiveWindow(since, until)
	return since, until, nil
}

// ArchiveLogs is GET /api/v1/logs/archive. Same budget and same truncation
// reporting as the page; a script must see Truncated too.
func (a *LogsAPI) ArchiveLogs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if a.arch == nil {
		writeJSONError(w, http.StatusNotImplemented, "archive unavailable")
		return
	}
	// Plan gate before the first manifest query or bucket call, same as the
	// HTML surfaces. The API is the easier way in, so it cannot be the weaker
	// check — including when the bundle was wired without an org store: no way
	// to check the plan is a refusal, not a pass.
	if a.arch.Orgs == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "archive entitlement unavailable")
		return
	}
	org, err := a.arch.Orgs.GetOrg(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !plan.CanArchive(org) {
		writeJSONError(w, http.StatusForbidden, "upgrade required: the log archive")
		return
	}
	since, until, err := parseAPIArchiveWindow(r.URL.Query())
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pid := domain.ProjectID(r.URL.Query().Get("project"))
	dest, err := a.arch.Resolver.Resolve(r.Context(), orgID, pid)
	if err != nil || dest == nil {
		writeJSONError(w, http.StatusNotFound, "no archive destination for project")
		return
	}
	q := domain.ArchiveQuery{OrgID: orgID, ProjectID: pid, Category: r.URL.Query().Get("category"), Since: since, Until: until}
	f := domain.RowFilter{Level: r.URL.Query().Get("level"), Search: r.URL.Query().Get("q"), Since: since, Until: until}
	rows, stats, err := archive.Search(r.Context(), a.arch.Manifest, a.arch.OpenBucket, *dest, q, f, a.arch.Budget)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows, "stats": stats})
}
