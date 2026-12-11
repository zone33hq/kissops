// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// agentActivityPageSize is how many calls an activity page lists (§6: 50).
const agentActivityPageSize = 50

// agentInputSummaryMax bounds the table's one-line view of a call's input.
const agentInputSummaryMax = 120

// visibleProjectIDs is the audit listing's project filter: nil for a viewer
// who sees every project, otherwise the ids they see (possibly none).
func (v agentViewer) visibleProjectIDs() []domain.ProjectID {
	if !v.Restricted {
		return nil
	}
	return append([]domain.ProjectID{}, projectIDsOf(v.Visible)...)
}

// canSeeCall reports whether the viewer may read an audit row (D11): a call of
// their own key, or any call for an owner or admin; and, for a viewer
// restricted to some projects, only a call naming one of them.
func (v agentViewer) canSeeCall(row domain.AgentAuditRow) bool {
	if !v.Manager && row.OwnerUserID != v.UserID {
		return false
	}
	if !v.Restricted {
		return true
	}
	return row.ProjectID != "" && slices.ContainsFunc(v.Visible, func(p domain.Project) bool { return p.ID == row.ProjectID })
}

// agentActivityFilter is an activity page's query string.
type agentActivityFilter struct {
	Key, Tool, Status, Since string
}

// agentCallRow is one call in the activity table.
type agentCallRow struct {
	Row     domain.AgentAuditRow
	KeyName string
	Project string
	Input   string
	Class   string // domain.AgentCallOK, AgentCallDenied or AgentCallError
}

// Activity is GET /settings/agents/activity: every key's calls, for owners and
// admins. Anyone else gets 404, as for a page that is not there.
func (h *AgentsHandler) Activity(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !v.Manager {
		http.NotFound(w, r)
		return
	}
	keys, err := h.meta.ListAgentKeys(r.Context(), v.OrgID, "")
	if err != nil {
		slog.Error("agents: activity key list failed", "org", v.OrgID, "err", err)
		http.Error(w, "could not list agent keys", http.StatusInternalServerError)
		return
	}
	h.renderActivity(w, r, v, nil, keys)
}

// KeyActivity is GET /settings/agents/{id}/activity: one key's calls, for the
// key's owner or an owner or admin. Anyone else gets 404.
func (h *AgentsHandler) KeyActivity(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	k, err := h.meta.GetAgentKey(r.Context(), v.OrgID, domain.AgentKeyID(r.PathValue("id")))
	if errors.Is(err, domain.ErrNotFound) || (err == nil && !v.Manager && k.CreatedBy != v.UserID) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.Error("agents: activity key lookup failed", "org", v.OrgID, "agent_key", r.PathValue("id"), "err", err)
		http.Error(w, "could not load the agent key", http.StatusInternalServerError)
		return
	}
	h.renderActivity(w, r, v, k, []domain.AgentKey{*k})
}

// renderActivity lists the calls the filters select among those v may see:
// key's alone when key is set. It asks one row more than a page to know
// whether older calls follow.
func (h *AgentsHandler) renderActivity(w http.ResponseWriter, r *http.Request, v agentViewer, key *domain.AgentKey, keys []domain.AgentKey) {
	q := r.URL.Query()
	f := agentActivityFilter{Key: q.Get("key"), Tool: strings.TrimSpace(q.Get("tool")), Status: q.Get("status"), Since: q.Get("since")}
	path := "/settings/agents/activity"
	aq := domain.AgentAuditQuery{OrgID: v.OrgID, KeyID: domain.AgentKeyID(f.Key), ProjectIDs: v.visibleProjectIDs(),
		Tool: f.Tool, Limit: agentActivityPageSize + 1}
	if key != nil {
		path = "/settings/agents/" + string(key.ID) + "/activity"
		f.Key, aq.KeyID = "", key.ID
	}
	switch f.Status {
	case "", domain.AgentCallOK, domain.AgentCallDenied, domain.AgentCallError:
		aq.Status = f.Status
	default:
		http.Error(w, "status must be ok, denied or error", http.StatusBadRequest)
		return
	}
	if f.Since != "" {
		since, err := parseAgentTime(f.Since, h.now().UTC())
		if err != nil {
			http.Error(w, "since must be a duration such as 24h or 7d", http.StatusBadRequest)
			return
		}
		aq.Since = since
	}
	if c := q.Get("cursor"); c != "" {
		cur, err := decodeAgentAuditCursor(c)
		if err != nil {
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
		aq.Before = cur
	}
	rows, err := h.meta.ListAgentAuditCalls(r.Context(), aq)
	if err != nil {
		slog.Error("agents: activity call list failed", "org", v.OrgID, "err", err)
		http.Error(w, "could not list agent calls", http.StatusInternalServerError)
		return
	}
	next := ""
	if len(rows) > agentActivityPageSize {
		rows = rows[:agentActivityPageSize]
		last := rows[len(rows)-1]
		// The next link carries the absolute since we just resolved, not the
		// filter's raw value: a relative "since=24h" re-resolved against a
		// later request's now() would slide the window's start forward page
		// to page, silently dropping calls from the original window.
		since := f.Since
		if !aq.Since.IsZero() {
			since = aq.Since.Format(time.RFC3339)
		}
		nq := url.Values{}
		for name, val := range map[string]string{"key": f.Key, "tool": f.Tool, "status": f.Status, "since": since} {
			if val != "" {
				nq.Set(name, val)
			}
		}
		nq.Set("cursor", encodeAgentAuditCursor(domain.AgentAuditCursor{TS: last.Timestamp, ID: last.ID}))
		next = path + "?" + nq.Encode()
	}
	names := map[domain.AgentKeyID]string{}
	for _, k := range keys {
		names[k.ID] = k.Name
	}
	slugs := slugsByID(v.Visible)
	calls := make([]agentCallRow, 0, len(rows))
	for _, row := range rows {
		c := agentCallRow{Row: row, KeyName: cmp.Or(names[row.KeyID], string(row.KeyID)), Project: "—",
			Input: agentInputSummary(row.InputJSON), Class: domain.AgentCallStatus(row.Status)}
		if row.ProjectID != "" {
			c.Project = cmp.Or(slugs[row.ProjectID], string(row.ProjectID))
		}
		calls = append(calls, c)
	}
	data := map[string]any{"Keys": keys, "Filter": f, "Calls": calls, "Next": next, "Path": path, "Restricted": v.Restricted}
	if key != nil {
		data["Key"] = key
	}
	h.render(w, r, "settings_agents_activity", http.StatusOK, data)
}

// Call is GET /settings/agents/{id}/activity/{call_id}, the lazy row expand:
// the call's input and its output, decompressed, as indented JSON. The row
// must belong to key {id} and be one the viewer may see (D11); anything else
// is 404.
func (h *AgentsHandler) Call(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	row, err := h.meta.GetAgentAuditCall(r.Context(), v.OrgID, r.PathValue("call_id"))
	if errors.Is(err, domain.ErrNotFound) ||
		(err == nil && (row.KeyID != domain.AgentKeyID(r.PathValue("id")) || !v.canSeeCall(*row))) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.Error("agents: activity call lookup failed", "org", v.OrgID, "agent_key", r.PathValue("id"), "call", r.PathValue("call_id"), "err", err)
		http.Error(w, "could not load the call", http.StatusInternalServerError)
		return
	}
	output, err := gunzipAuditOutput(row.OutputGz)
	outText := prettyJSON(output) // a truncated output is not valid JSON and shows as stored
	if err != nil {
		outText = "(the stored output could not be decompressed)"
	}
	h.fragment(w, "settings_agents_activity", "_agent_call", map[string]any{
		"Row":    row,
		"Input":  prettyJSON([]byte(row.InputJSON)),
		"Output": outText,
	})
}

// gunzipAuditOutput decompresses a stored output, which the audit writer caps
// at auth.AgentAuditOutputCap bytes before compressing.
func gunzipAuditOutput(gz []byte) ([]byte, error) {
	if len(gz) == 0 {
		return nil, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, auth.AgentAuditOutputCap+1))
}

// agentInputSummary renders a call's input_json as the table's one-line view:
// query parameters as key=value in key order, then "body" if there was one.
func agentInputSummary(inputJSON string) string {
	var in struct {
		Query map[string][]any `json:"query"`
		Body  any              `json:"body"`
	}
	if err := json.Unmarshal([]byte(inputJSON), &in); err != nil {
		return ""
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(in.Query)) {
		for _, val := range in.Query[k] {
			parts = append(parts, fmt.Sprintf("%s=%v", k, val))
		}
	}
	if in.Body != nil {
		parts = append(parts, "body")
	}
	s := strings.Join(parts, " ")
	if len(s) > agentInputSummaryMax {
		cut := agentInputSummaryMax
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// encodeAgentAuditCursor makes the opaque "older calls" cursor.
func encodeAgentAuditCursor(c domain.AgentAuditCursor) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.TS.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

// decodeAgentAuditCursor reads a cursor made by encodeAgentAuditCursor.
func decodeAgentAuditCursor(s string) (domain.AgentAuditCursor, error) {
	bad := errors.New("invalid cursor")
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return domain.AgentAuditCursor{}, bad
	}
	ts, id, ok := strings.Cut(string(raw), "|")
	t, err := time.Parse(time.RFC3339Nano, ts)
	if !ok || err != nil || id == "" {
		return domain.AgentAuditCursor{}, bad
	}
	return domain.AgentAuditCursor{TS: t, ID: id}, nil
}
