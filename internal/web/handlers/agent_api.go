// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// Agent API limits (spec §2 and §4). They apply to every key, raw included.
const (
	agentDefaultLimit     = 50
	agentMaxLimit         = 200
	agentMaxOffset        = 10000
	agentLogRawMax        = 4 << 10
	agentMaxFrames        = 30
	agentVarsMax          = 1 << 10
	agentMaxBreadcrumbs   = 30
	agentHostOfflineAfter = 15 * time.Minute // the hosts page's "crit" staleness
	agentDiskAttentionPct = 90
)

// AgentAPIMeta is what the agent read API needs from the meta store.
type AgentAPIMeta interface {
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
	ListAlertsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, statusFilter string, sinceDays, limit int) ([]domain.Alert, error)
	GetAlert(ctx context.Context, orgID domain.OrgID, id domain.AlertID) (*domain.Alert, error)
	ListAlertTimeline(ctx context.Context, orgID domain.OrgID, alertID domain.AlertID, kinds []string) ([]domain.AlertTimelineEntry, error)
	ListPingMonitorsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.PingMonitor, error)
	ListProjectHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (domain.ProjectHostView, error)
}

// AgentAPIEvents is what the agent read API needs from the event store.
type AgentAPIEvents interface {
	ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error)
	GetGroupByKey(ctx context.Context, orgID domain.OrgID, groupKey string, projectIDs []domain.ProjectID) (*domain.ErrorGroup, error)
	ListErrorEvents(ctx context.Context, q domain.ErrorEventQuery) ([]domain.ErrorEvent, error)
	ListErrorTimeline(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, limit int) ([]domain.ErrorGroupTimelineEntry, error)
	ListProjectReleases(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since time.Time, limit int) ([]domain.ProjectRelease, error)
	BucketErrorsForGroups(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, since, until time.Time, buckets int) (map[string][]uint32, error)
	SearchLogs(ctx context.Context, q domain.LogQuery) ([]domain.LogEvent, error)
	ContextLogs(ctx context.Context, q domain.ContextQuery) ([]domain.LogEvent, error)
	LastPing(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID) (*domain.PingEvent, error)
	ListLatestVitals(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.HostVitalsLatest, error)
	ListLatestVitalsForAgents(ctx context.Context, orgID domain.OrgID, agentIDs []string) ([]domain.HostVitalsLatest, error)
}

// AgentAPI serves /api/v1/agent/*: read-only JSON for agent keys. Auth, rate
// limit, signal checks and audit happen in middleware before a handler runs;
// a handler resolves projects inside the key's effective scope, builds
// snake_case DTOs, truncates, and writes through writeAgentJSON, which runs
// the key's Lens over every string.
type AgentAPI struct {
	meta   AgentAPIMeta
	events AgentAPIEvents
	now    func() time.Time
}

// NewAgentAPI wires the agent read API.
func NewAgentAPI(meta AgentAPIMeta, events AgentAPIEvents) *AgentAPI {
	return &AgentAPI{meta: meta, events: events, now: time.Now}
}

// agentErr is an error response a helper hands back to its handler.
type agentErr struct {
	status int
	body   auth.AgentError
}

func agentFail(w http.ResponseWriter, e *agentErr) { auth.WriteAgentError(w, e.status, e.body) }

func agentBadRequest(msg string) *agentErr {
	return &agentErr{http.StatusBadRequest, auth.AgentError{Error: "bad_request", Message: msg}}
}

func agentNotFound(what string) *agentErr {
	return &agentErr{http.StatusNotFound, auth.AgentError{Error: "not_found", Message: what + " not found"}}
}

func agentInternal(err error) *agentErr {
	slog.Error("agent api: internal error", "err", err)
	return &agentErr{http.StatusInternalServerError, auth.AgentError{Error: "internal", Message: "the server could not complete the call"}}
}

// agentOf returns the caller. The middleware chain guarantees one.
func agentOf(r *http.Request) *auth.AgentRequest {
	ag, _ := auth.AgentFromContext(r.Context())
	return ag
}

// writeAgentJSON encodes v and runs the key's Lens over every string value,
// so no handler can forget it. A raw key's Lens is nil and changes nothing.
func writeAgentJSON(w http.ResponseWriter, r *http.Request, v any) {
	body, err := agentJSONBytes(v)
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	if ag := agentOf(r); ag != nil {
		out, err := ag.Lens.JSON(body)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		body = out
	}
	auth.WriteAgentJSON(w, http.StatusOK, body)
}

// agentJSONBytes encodes v as the agent API sends it: no HTML escaping, no
// trailing newline. The Settings → Agents preview uses it too, so what it
// shows is byte for byte what an agent would get.
func agentJSONBytes(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// agentProjects resolves ?project= (a slug or an id) to the projects a call
// covers: the named project, or every project in scope when none is named. A
// project outside the key's scope is a 404, the same answer as one that does
// not exist. A project parameter that is present but blank is a 400, never
// "every project" (I3). The list can be empty: a caller that needs one
// project checks its length.
func (a *AgentAPI) agentProjects(r *http.Request, ag *auth.AgentRequest) ([]domain.Project, *agentErr) {
	q := r.URL.Query()
	want := strings.TrimSpace(q.Get("project"))
	if want == "" && q.Has("project") {
		return nil, &agentErr{http.StatusBadRequest, auth.AgentError{Error: "invalid_project", Message: "project must be a project slug or id; omit it for every project"}}
	}
	all, err := a.meta.ListProjects(r.Context(), ag.Principal.Key.OrgID)
	if err != nil {
		return nil, agentInternal(err)
	}
	var out []domain.Project
	for _, p := range all {
		if ag.Scope.HasProject(p.ID) && (want == "" || string(p.ID) == want || p.Slug == want) {
			out = append(out, p)
		}
	}
	if want != "" {
		if len(out) == 0 {
			return nil, agentNotFound("project")
		}
		out = out[:1]
		auth.SetAgentAuditProject(r.Context(), out[0].ID)
	}
	return out, nil
}

// parseAgentTime reads since/until: a duration back from now ("90m", "24h",
// "7d") or an RFC3339 time. Empty is the zero time.
func parseAgentTime(v string, now time.Time) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, nil
	}
	if days, ok := strings.CutSuffix(v, "d"); ok {
		if n, err := strconv.Atoi(days); err == nil && n >= 0 {
			return now.Add(-time.Duration(n) * 24 * time.Hour), nil
		}
	}
	if d, err := time.ParseDuration(v); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, errors.New("want a duration such as 90m or 7d, or an RFC3339 time")
}

// agentPage reads limit (default 50, max 200) and the opaque cursor.
func agentPage(q url.Values) (limit, offset int, e *agentErr) {
	limit = agentDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, 0, agentBadRequest("limit must be a positive integer")
		}
		limit = min(n, agentMaxLimit)
	}
	if c := q.Get("cursor"); c != "" {
		raw, err := base64.RawURLEncoding.DecodeString(c)
		n, convErr := strconv.Atoi(strings.TrimPrefix(string(raw), "o:"))
		if err != nil || convErr != nil || !strings.HasPrefix(string(raw), "o:") || n < 0 || n > agentMaxOffset {
			return 0, 0, agentBadRequest("invalid cursor")
		}
		offset = n
	}
	return limit, offset, nil
}

// pageOf cuts one page out of a merged, sorted list fetched with
// offset+limit+1 rows. The cursor is empty on the last page, and once the next
// offset would pass maxRows. A page never reaches past maxRows, even when the
// merged list holds more.
func pageOf[T any](items []T, offset, limit, maxRows int) ([]T, string) {
	if offset >= min(len(items), maxRows) {
		return []T{}, ""
	}
	end := min(offset+limit, len(items), maxRows)
	next := ""
	if len(items) > end && end < maxRows {
		next = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
	}
	return items[offset:end], next
}

// agentProjectJSON names a project in responses.
type agentProjectJSON struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// Whoami is GET /api/v1/agent/whoami: the key and what it can do right now,
// after its creator's current rights are applied.
func (a *AgentAPI) Whoami(w http.ResponseWriter, r *http.Request) {
	ag := agentOf(r)
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	ps := make([]agentProjectJSON, 0, len(projects))
	for _, p := range projects {
		ps = append(ps, agentProjectJSON{ID: string(p.ID), Slug: p.Slug, Name: p.Name})
	}
	k := ag.Principal.Key
	writeAgentJSON(w, r, map[string]any{
		"key_id":     string(k.ID),
		"name":       k.Name,
		"owner":      ag.Principal.CreatorEmail,
		"access":     ag.Scope.Access,
		"privacy":    ag.Scope.Privacy,
		"projects":   ps,
		"signals":    ag.Scope.Signals,
		"expires_at": k.ExpiresAt,
	})
}

func projectIDsOf(ps []domain.Project) []domain.ProjectID {
	ids := make([]domain.ProjectID, len(ps))
	for i, p := range ps {
		ids[i] = p.ID
	}
	return ids
}

func slugsByID(ps []domain.Project) map[domain.ProjectID]string {
	m := make(map[domain.ProjectID]string, len(ps))
	for _, p := range ps {
		m[p.ID] = p.Slug
	}
	return m
}

// agentWindow reads since and until. defaultSince applies when since is empty.
// A bad value gets a fixed message: an error body is stored unfiltered in the
// audit output, so it never quotes what the caller sent (I2).
func agentWindow(q url.Values, now time.Time, defaultSince time.Duration) (since, until time.Time, e *agentErr) {
	since, err := parseAgentTime(q.Get("since"), now)
	if err != nil {
		return since, until, agentBadRequest("invalid since: use a duration like 24h or 7d, or an RFC3339 time")
	}
	if since.IsZero() && defaultSince > 0 {
		since = now.Add(-defaultSince)
	}
	until, err = parseAgentTime(q.Get("until"), now)
	if err != nil {
		return since, until, agentBadRequest("invalid until: use a duration like 24h or 7d, or an RFC3339 time")
	}
	return since, until, nil
}
