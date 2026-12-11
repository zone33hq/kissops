// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// agentLogsMaxRows is how deep log search pages go: SearchLogs reads at most
// 500 rows per query. Past that, narrow since/until.
const agentLogsMaxRows = 499

// agentLogsDefaultSince is the search window when since is not given.
const agentLogsDefaultSince = 24 * time.Hour

type agentLogJSON struct {
	Timestamp    time.Time `json:"ts"`
	Project      string    `json:"project"`
	Category     string    `json:"category"`
	Level        string    `json:"level,omitempty"`
	Source       string    `json:"source,omitempty"`
	Raw          string    `json:"raw"`
	RawTruncated bool      `json:"raw_truncated,omitempty"`
}

// toAgentLog tokenizes raw before cutting it to agentLogRawMax, so a cut can
// never leave half an email address behind.
func toAgentLog(ag *auth.AgentRequest, e domain.LogEvent, slug string) agentLogJSON {
	raw := ag.Lens.String(string(e.Raw))
	out := agentLogJSON{Timestamp: e.Timestamp, Project: slug, Category: e.Category, Level: e.Level, Source: e.Source}
	if len(raw) > agentLogRawMax {
		cut := agentLogRawMax
		for cut > 0 && !utf8.RuneStart(raw[cut]) {
			cut--
		}
		raw, out.RawTruncated = raw[:cut], true
	}
	out.Raw = raw
	return out
}

// AgentLogCategoryParam returns the normalized ?category= value from r ("" if
// none was given): lowercased and trimmed. This is the one place a raw query
// value becomes a log category name — requireAgentRoute
// (internal/app/authz.go) and agentLogCategories both start from it, so a
// category spelled with different case or padding is treated identically by
// the route's signal check and by the data filter.
func AgentLogCategoryParam(r *http.Request) string {
	return strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
}

// AgentLogSignal returns the domain signal for a log category
// (AgentLogCategoryParam's "app" -> "logs:app"), or "" for no category. This
// is the one place the "logs:" prefix convention lives: requireAgentRoute
// (internal/app/authz.go) and agentLogCategories both call it, so
// authorization and the data filter cannot drift on the mapping (M6).
func AgentLogSignal(category string) string {
	if category == "" {
		return ""
	}
	return "logs:" + category
}

// agentLogCategories is the category a call names, or every category in
// scope. The signal check for a named category already ran in middleware.
func agentLogCategories(r *http.Request, ag *auth.AgentRequest) []string {
	if c := AgentLogCategoryParam(r); c != "" {
		return []string{c}
	}
	return ag.Scope.LogCategories()
}

// Logs is GET /api/v1/agent/logs?project&category&level&q&since&until&cursor&limit.
// Without category it searches every granted category. since defaults to 24h.
func (a *AgentAPI) Logs(w http.ResponseWriter, r *http.Request) {
	ag, q, now := agentOf(r), r.URL.Query(), a.now().UTC()
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	limit, offset, e := agentPage(q)
	if e != nil {
		agentFail(w, e)
		return
	}
	since, until, e := agentWindow(q, now, agentLogsDefaultSince)
	if e != nil {
		agentFail(w, e)
		return
	}
	fetch := min(offset+limit+1, agentLogsMaxRows+1)
	var merged []domain.LogEvent
	for _, p := range projects {
		for _, cat := range agentLogCategories(r, ag) {
			rows, err := a.events.SearchLogs(r.Context(), domain.LogQuery{
				OrgID: ag.Principal.Key.OrgID, ProjectID: p.ID, Category: cat,
				Since: since, Until: until, Search: q.Get("q"), Level: q.Get("level"), Limit: fetch,
			})
			if err != nil {
				agentFail(w, agentInternal(err))
				return
			}
			merged = append(merged, rows...)
		}
	}
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].Timestamp.After(merged[j].Timestamp) })
	page, next := pageOf(merged, offset, limit, agentLogsMaxRows)
	slugs := slugsByID(projects)
	out := make([]agentLogJSON, 0, len(page))
	for _, l := range page {
		out = append(out, toAgentLog(ag, l, slugs[l.ProjectID]))
	}
	auth.SetAgentAuditRows(r.Context(), len(out))
	writeAgentJSON(w, r, map[string]any{"logs": out, "next_cursor": next})
}

// LogContext is GET /api/v1/agent/logs/context?project&category&source&ts:
// the 20 lines before and after ts from one source. project, category and ts
// are required.
func (a *AgentAPI) LogContext(w http.ResponseWriter, r *http.Request) {
	ag, q := agentOf(r), r.URL.Query()
	// Both checks use the values the rest of the call uses: agentProjects
	// trims project, and requireAgentRoute checked the normalized category.
	category := AgentLogCategoryParam(r)
	if strings.TrimSpace(q.Get("project")) == "" || category == "" {
		agentFail(w, agentBadRequest("project and category are required"))
		return
	}
	around, err := time.Parse(time.RFC3339Nano, q.Get("ts"))
	if err != nil {
		agentFail(w, agentBadRequest("ts must be an RFC3339 time"))
		return
	}
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	if len(projects) == 0 {
		agentFail(w, agentNotFound("project"))
		return
	}
	p := projects[0]
	rows, err := a.events.ContextLogs(r.Context(), domain.ContextQuery{
		OrgID: ag.Principal.Key.OrgID, ProjectID: p.ID, Category: category,
		Source: q.Get("source"), Around: around, Before: 20, After: 20,
	})
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	out := make([]agentLogJSON, 0, len(rows))
	for _, l := range rows {
		out = append(out, toAgentLog(ag, l, p.Slug))
	}
	auth.SetAgentAuditRows(r.Context(), len(out))
	writeAgentJSON(w, r, map[string]any{"logs": out})
}
