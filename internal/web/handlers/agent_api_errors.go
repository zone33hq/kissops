// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
)

type agentGroupJSON struct {
	GroupKey   string    `json:"group_key"`
	Project    string    `json:"project"`
	Title      string    `json:"title"`
	Culprit    string    `json:"culprit,omitempty"`
	Status     string    `json:"status"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	EventCount int64     `json:"event_count"`
}

func toAgentGroup(g domain.ErrorGroup, slug string) agentGroupJSON {
	return agentGroupJSON{
		GroupKey: g.GroupKey, Project: slug, Title: g.Title, Culprit: g.Culprit, Status: g.Status,
		FirstSeen: g.FirstSeen, LastSeen: g.LastSeen, EventCount: g.EventCount,
	}
}

type agentFrameJSON struct {
	Function      string         `json:"function,omitempty"`
	Module        string         `json:"module,omitempty"`
	Filename      string         `json:"filename,omitempty"`
	AbsPath       string         `json:"abs_path,omitempty"`
	Lineno        int            `json:"lineno,omitempty"`
	Colno         int            `json:"colno,omitempty"`
	ContextLine   string         `json:"context_line,omitempty"`
	PreContext    []string       `json:"pre_context,omitempty"`
	PostContext   []string       `json:"post_context,omitempty"`
	InApp         bool           `json:"in_app"`
	Vars          map[string]any `json:"vars,omitempty"`
	VarsTruncated bool           `json:"vars_truncated,omitempty"`
}

type agentEventJSON struct {
	ID                 string                 `json:"id"`
	Timestamp          time.Time              `json:"timestamp"`
	Level              string                 `json:"level,omitempty"`
	Platform           string                 `json:"platform,omitempty"`
	Message            string                 `json:"message,omitempty"`
	ExceptionType      string                 `json:"exception_type,omitempty"`
	ExceptionValue     string                 `json:"exception_value,omitempty"`
	Frames             []agentFrameJSON       `json:"frames"`
	FramesOmitted      int                    `json:"frames_omitted,omitempty"`
	Breadcrumbs        []domain.Breadcrumb    `json:"breadcrumbs"`
	BreadcrumbsOmitted int                    `json:"breadcrumbs_omitted,omitempty"`
	Request            *domain.RequestContext `json:"request,omitempty"`
	User               *domain.UserContext    `json:"user,omitempty"`
	Tags               map[string]string      `json:"tags,omitempty"`
	Extra              map[string]any         `json:"extra,omitempty"`
	Release            string                 `json:"release,omitempty"`
	Environment        string                 `json:"environment,omitempty"`
	ServerName         string                 `json:"server_name,omitempty"`
}

type agentTimelineJSON struct {
	Kind      string    `json:"kind"`
	ActorID   string    `json:"actor_id,omitempty"`
	Body      string    `json:"body,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// keepFrames returns at most agentMaxFrames frames, in their original order.
// In-app frames are kept first, nearest the crash (the end of the list)
// first; library frames nearest the crash fill what is left.
func keepFrames(frames []domain.StackFrame) ([]domain.StackFrame, int) {
	if len(frames) <= agentMaxFrames {
		return frames, 0
	}
	keep := make([]bool, len(frames))
	n := 0
	for _, inApp := range []bool{true, false} {
		for i := len(frames) - 1; i >= 0 && n < agentMaxFrames; i-- {
			if !keep[i] && frames[i].InApp == inApp {
				keep[i] = true
				n++
			}
		}
	}
	out := make([]domain.StackFrame, 0, n)
	for i, f := range frames {
		if keep[i] {
			out = append(out, f)
		}
	}
	return out, len(frames) - n
}

// capVars keeps a frame's variables, in name order, while their JSON stays
// within agentVarsMax bytes. Each variable is measured as the agent receives
// it, after lens (a token is longer than the email it replaces). Whole
// variables are dropped, never cut; one that does not fit is skipped and the
// next ones are still tried.
func capVars(lens *privacy.Lens, vars map[string]any) (map[string]any, bool) {
	if len(vars) == 0 {
		return vars, false
	}
	out := map[string]any{}
	cut := false
	size := 1 // "{" and, per entry, its bytes plus "," or "}"
	for _, k := range slices.Sorted(maps.Keys(vars)) {
		b, err := json.Marshal(lens.Value(map[string]any{k: vars[k]}))
		if err != nil {
			continue
		}
		if size+len(b)-1 > agentVarsMax {
			cut = true
			continue
		}
		out[k] = vars[k]
		size += len(b) - 1
	}
	return out, cut
}

// toAgentEvent builds the event DTO with every truncation applied and the
// structured user fields tokenized. Free-text strings are tokenized later, by
// writeAgentJSON.
func toAgentEvent(ag *auth.AgentRequest, e domain.ErrorEvent) agentEventJSON {
	frames, omitted := keepFrames(e.StackTrace)
	out := agentEventJSON{
		ID: e.ID, Timestamp: e.Timestamp, Level: e.Level, Platform: e.Platform, Message: e.Message,
		ExceptionType: e.ExcType, ExceptionValue: e.ExcValue, FramesOmitted: omitted,
		Frames: make([]agentFrameJSON, 0, len(frames)), Request: e.Request, User: ag.Lens.User(e.User),
		Tags: e.Tags, Extra: e.Extra, Release: e.Release, Environment: e.Environment, ServerName: e.ServerName,
		Breadcrumbs: e.Breadcrumbs,
	}
	for _, f := range frames {
		vars, cut := capVars(ag.Lens, f.Vars)
		out.Frames = append(out.Frames, agentFrameJSON{
			Function: f.Function, Module: f.Module, Filename: f.Filename, AbsPath: f.AbsPath,
			Lineno: f.Lineno, Colno: f.Colno, ContextLine: f.ContextLine, PreContext: f.PreContext,
			PostContext: f.PostContext, InApp: f.InApp, Vars: vars, VarsTruncated: cut,
		})
	}
	if n := len(out.Breadcrumbs); n > agentMaxBreadcrumbs {
		out.BreadcrumbsOmitted = n - agentMaxBreadcrumbs
		out.Breadcrumbs = out.Breadcrumbs[n-agentMaxBreadcrumbs:]
	}
	if out.Breadcrumbs == nil {
		out.Breadcrumbs = []domain.Breadcrumb{}
	}
	return out
}

// Groups is GET /api/v1/agent/groups?project&status&q&since&cursor&limit,
// newest activity first.
func (a *AgentAPI) Groups(w http.ResponseWriter, r *http.Request) {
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
	since, _, e := agentWindow(q, now, 0)
	if e != nil {
		agentFail(w, e)
		return
	}
	status := q.Get("status")
	switch status {
	case "", "open", "resolved", "muted":
	case "any":
		status = ""
	default:
		agentFail(w, agentBadRequest("status must be open, resolved, muted or any"))
		return
	}
	var merged []domain.ErrorGroup
	for _, p := range projects {
		pid := p.ID
		gq := domain.ErrorGroupQuery{
			OrgID: ag.Principal.Key.OrgID, ProjectID: &pid, Status: status,
			Search: strings.TrimSpace(q.Get("q")), Limit: offset + limit + 1,
		}
		if !since.IsZero() {
			gq.Since = &since
		}
		gs, err := a.events.ListErrorGroups(r.Context(), gq)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		merged = append(merged, gs...)
	}
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].LastSeen.After(merged[j].LastSeen) })
	page, next := pageOf(merged, offset, limit, agentMaxOffset)
	slugs := slugsByID(projects)
	out := make([]agentGroupJSON, 0, len(page))
	for _, g := range page {
		out = append(out, toAgentGroup(g, slugs[g.ProjectID]))
	}
	auth.SetAgentAuditRows(r.Context(), len(out))
	writeAgentJSON(w, r, map[string]any{"groups": out, "next_cursor": next})
}

// Group is GET /api/v1/agent/groups/{group_key}?project&events=5: the group,
// its latest events (1 to 20) and its timeline.
func (a *AgentAPI) Group(w http.ResponseWriter, r *http.Request) {
	ag := agentOf(r)
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	n := 5
	if v := r.URL.Query().Get("events"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 1 || parsed > 20 {
			agentFail(w, agentBadRequest("events must be between 1 and 20"))
			return
		}
		n = parsed
	}
	org, slugs := ag.Principal.Key.OrgID, slugsByID(projects)
	g, err := a.events.GetGroupByKey(r.Context(), org, r.PathValue("group_key"), projectIDsOf(projects))
	if errors.Is(err, domain.ErrNotFound) {
		agentFail(w, agentNotFound("group"))
		return
	}
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	if _, covered := slugs[g.ProjectID]; !covered {
		agentFail(w, agentNotFound("group"))
		return
	}
	events, err := a.events.ListErrorEvents(r.Context(), domain.ErrorEventQuery{
		OrgID: org, ProjectID: g.ProjectID, GroupKey: g.GroupKey, Limit: n,
	})
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	timeline, err := a.events.ListErrorTimeline(r.Context(), org, g.ProjectID, g.GroupKey, 50)
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	evs := make([]agentEventJSON, 0, len(events))
	releases := []string{}
	for _, ev := range events {
		evs = append(evs, toAgentEvent(ag, ev))
		if ev.Release != "" && !slices.Contains(releases, ev.Release) {
			releases = append(releases, ev.Release)
		}
	}
	tl := make([]agentTimelineJSON, 0, len(timeline))
	for _, t := range timeline {
		item := agentTimelineJSON{Kind: t.Kind, Body: t.Body, CreatedAt: t.CreatedAt}
		if t.ActorID != nil {
			item.ActorID = string(*t.ActorID)
		}
		tl = append(tl, item)
	}
	// The audit row names the project of the group returned, set last (I4).
	auth.SetAgentAuditProject(r.Context(), g.ProjectID)
	auth.SetAgentAuditRows(r.Context(), len(evs))
	writeAgentJSON(w, r, map[string]any{
		"group":         toAgentGroup(*g, slugs[g.ProjectID]),
		"events":        evs,
		"releases_seen": releases,
		"timeline":      tl,
	})
}
