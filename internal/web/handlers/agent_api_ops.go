// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
)

// agentAlertsMaxRows is how deep alert pages go: ListAlertsForProject reads
// at most 500 alerts per project.
const agentAlertsMaxRows = 500

// agentEvidenceJSON points from an alert to where to look next.
type agentEvidenceJSON struct {
	GroupKey string `json:"group_key,omitempty"`
	Monitor  string `json:"monitor,omitempty"`
	Host     string `json:"host,omitempty"`
	LogQuery string `json:"log_query,omitempty"`
}

type agentAlertJSON struct {
	ID          string            `json:"id"`
	Project     string            `json:"project,omitempty"`
	Title       string            `json:"title"`
	Summary     string            `json:"summary,omitempty"`
	Severity    string            `json:"severity"`
	Status      string            `json:"status"`
	Source      string            `json:"source"`
	TriggerKind string            `json:"trigger_kind,omitempty"`
	FiredCount  int64             `json:"fired_count"`
	OpenedAt    time.Time         `json:"opened_at"`
	LastFiredAt time.Time         `json:"last_fired_at"`
	AckedAt     *time.Time        `json:"acked_at,omitempty"`
	ResolvedAt  *time.Time        `json:"resolved_at,omitempty"`
	Resolved    string            `json:"resolved_reason,omitempty"`
	Evidence    agentEvidenceJSON `json:"evidence"`
}

// toAgentAlert builds the DTO. Evidence is what the alert itself names: the
// monitor that opened it, or the group of an error-group threshold alert.
func toAgentAlert(al domain.Alert, slug string) agentAlertJSON {
	out := agentAlertJSON{
		ID: string(al.ID), Project: slug, Title: al.Title, Summary: al.Summary,
		Severity: string(al.Severity), Status: string(al.Status), Source: string(al.Source),
		TriggerKind: al.TriggerKind, FiredCount: al.FiredCount, OpenedAt: al.OpenedAt,
		LastFiredAt: al.LastFiredAt, AckedAt: al.AckedAt, ResolvedAt: al.ResolvedAt, Resolved: al.ResolvedReason,
	}
	if al.MonitorID != nil {
		out.Evidence.Monitor = string(*al.MonitorID)
	}
	if key, ok := strings.CutPrefix(al.DedupKey, "error_group_threshold:"); ok {
		out.Evidence.GroupKey = key
	}
	return out
}

// Alerts is GET /api/v1/agent/alerts?project&status&since&until&cursor&limit,
// most recently fired first. since and until filter on last_fired_at.
func (a *AgentAPI) Alerts(w http.ResponseWriter, r *http.Request) {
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
	since, until, e := agentWindow(q, now, 0)
	if e != nil {
		agentFail(w, e)
		return
	}
	status := q.Get("status")
	switch status {
	case "", "any":
		status = "any"
	case "open", "acked", "resolved":
	default:
		agentFail(w, agentBadRequest("status must be open, acked, resolved or any"))
		return
	}
	var merged []domain.Alert
	for _, p := range projects {
		list, err := a.meta.ListAlertsForProject(r.Context(), ag.Principal.Key.OrgID, p.ID, status, 0, agentAlertsMaxRows)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		for _, al := range list {
			if (since.IsZero() || !al.LastFiredAt.Before(since)) && (until.IsZero() || al.LastFiredAt.Before(until)) {
				merged = append(merged, al)
			}
		}
	}
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].LastFiredAt.After(merged[j].LastFiredAt) })
	page, next := pageOf(merged, offset, limit, agentAlertsMaxRows)
	slugs := slugsByID(projects)
	out := make([]agentAlertJSON, 0, len(page))
	for _, al := range page {
		out = append(out, toAgentAlert(al, slugs[al.ProjectID]))
	}
	auth.SetAgentAuditRows(r.Context(), len(out))
	writeAgentJSON(w, r, map[string]any{"alerts": out, "next_cursor": next})
}

// Alert is GET /api/v1/agent/alerts/{id}: the alert, its payload and its
// timeline. An alert outside the projects the call covers (the key's scope,
// or the one ?project names), including one with no project, is a 404. The
// scope is resolved before the alert is read, and the audit row names the
// returned alert's project, set last (I4).
func (a *AgentAPI) Alert(w http.ResponseWriter, r *http.Request) {
	ag := agentOf(r)
	org := ag.Principal.Key.OrgID
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	slugs := slugsByID(projects)
	al, err := a.meta.GetAlert(r.Context(), org, domain.AlertID(r.PathValue("id")))
	if errors.Is(err, domain.ErrNotFound) {
		agentFail(w, agentNotFound("alert"))
		return
	}
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	if _, covered := slugs[al.ProjectID]; !covered || !ag.Scope.HasProject(al.ProjectID) {
		agentFail(w, agentNotFound("alert"))
		return
	}
	timeline, err := a.meta.ListAlertTimeline(r.Context(), org, al.ID, nil)
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	tl := make([]agentTimelineJSON, 0, len(timeline))
	for _, t := range timeline {
		item := agentTimelineJSON{Kind: t.Kind, Body: t.Body, CreatedAt: t.CreatedAt}
		if t.ActorID != nil {
			item.ActorID = string(*t.ActorID)
		}
		tl = append(tl, item)
	}
	var payload any
	if len(al.Payload) > 0 {
		if json.Valid(al.Payload) {
			payload = json.RawMessage(al.Payload)
		} else {
			payload = string(al.Payload)
		}
	}
	auth.SetAgentAuditProject(r.Context(), al.ProjectID)
	auth.SetAgentAuditRows(r.Context(), 1)
	writeAgentJSON(w, r, map[string]any{
		"alert":    toAgentAlert(*al, slugs[al.ProjectID]),
		"payload":  payload,
		"timeline": tl,
	})
}

type agentMonitorJSON struct {
	ID             string     `json:"id"`
	Project        string     `json:"project"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	State          string     `json:"state"`
	LastPingAt     *time.Time `json:"last_ping_at,omitempty"`
	NextDueAt      *time.Time `json:"next_due_at,omitempty"`
	LastStatus     string     `json:"last_status,omitempty"`
	LastDurationMS int64      `json:"last_duration_ms,omitempty"`
	LastDetail     string     `json:"last_detail,omitempty"`
	LastSourceIP   string     `json:"last_source_ip,omitempty"`
}

// agentMonitors lists the monitors of projects with their state, the same
// classification every human surface uses (MonitorStateOf).
func (a *AgentAPI) agentMonitors(r *http.Request, ag *auth.AgentRequest, projects []domain.Project, now time.Time) ([]agentMonitorJSON, error) {
	org := ag.Principal.Key.OrgID
	var out []agentMonitorJSON
	for _, p := range projects {
		mons, err := a.meta.ListPingMonitorsForProject(r.Context(), org, p.ID)
		if err != nil {
			return nil, err
		}
		for _, m := range mons {
			last, err := a.events.LastPing(r.Context(), org, m.ID)
			if err != nil {
				last = nil // never pinged, or unreadable: MonitorStateOf treats both as "no report"
			}
			item := agentMonitorJSON{
				ID: string(m.ID), Project: p.Slug, Name: m.Name, Kind: m.Kind,
				State: string(MonitorStateOf(m, last, now)),
			}
			due := m.CreatedAt
			if last != nil {
				ts := last.Timestamp
				item.LastPingAt, due = &ts, ts
				item.LastStatus, item.LastDurationMS, item.LastDetail = last.Status, last.DurationMS, last.Detail
				item.LastSourceIP = ag.Lens.Token(privacy.KindIP, last.SourceIP)
			}
			if m.ExpectedEvery > 0 {
				next := due.Add(m.ExpectedEvery)
				item.NextDueAt = &next
			}
			out = append(out, item)
		}
	}
	return out, nil
}

// Monitors is GET /api/v1/agent/monitors?project.
func (a *AgentAPI) Monitors(w http.ResponseWriter, r *http.Request) {
	ag := agentOf(r)
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	mons, err := a.agentMonitors(r, ag, projects, a.now().UTC())
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	if mons == nil {
		mons = []agentMonitorJSON{}
	}
	auth.SetAgentAuditRows(r.Context(), len(mons))
	writeAgentJSON(w, r, map[string]any{"monitors": mons})
}

type agentHostJSON struct {
	AgentID      string    `json:"agent_id"`
	Project      string    `json:"project"`
	Hostname     string    `json:"hostname"`
	Linked       bool      `json:"linked,omitempty"`
	LastSeen     time.Time `json:"last_seen"`
	LastSampleAt time.Time `json:"last_sample_at,omitzero"`
	Offline      bool      `json:"offline"`
	CPUPct       float64   `json:"cpu_pct"`
	MemPct       float64   `json:"mem_pct"`
	SwapPct      float64   `json:"swap_pct"`
	DiskPct      float64   `json:"disk_pct"`
	InodesPct    float64   `json:"inodes_pct"`
	NetRxBps     float64   `json:"net_rx_bps"`
	NetTxBps     float64   `json:"net_tx_bps"`
	Containers   int       `json:"containers"`
}

// agentHosts lists the hosts each project sees, owned and linked, with their
// latest vitals, fetched the way the hosts page does.
func (a *AgentAPI) agentHosts(r *http.Request, ag *auth.AgentRequest, projects []domain.Project, now time.Time) ([]agentHostJSON, error) {
	org := ag.Principal.Key.OrgID
	var out []agentHostJSON
	for _, p := range projects {
		view, err := a.meta.ListProjectHosts(r.Context(), org, p.ID)
		if err != nil {
			return nil, err
		}
		latest, err := a.events.ListLatestVitals(r.Context(), org, p.ID)
		if err != nil {
			return nil, err
		}
		if ids := LinkedAgentIDs(view); len(ids) > 0 {
			extra, err := a.events.ListLatestVitalsForAgents(r.Context(), org, ids)
			if err != nil {
				return nil, err
			}
			latest = append(latest, extra...)
		}
		vitals := make(map[string]domain.HostVitalsLatest, len(latest))
		for _, v := range latest {
			vitals[v.AgentID] = v
		}
		for _, h := range view.Hosts {
			item := agentHostJSON{AgentID: h.AgentID, Project: p.Slug, Hostname: h.Hostname, Linked: view.LinkedIDs[h.AgentID], LastSeen: h.LastSeen}
			ref := h.LastSeen
			if v, ok := vitals[h.AgentID]; ok {
				item.LastSampleAt, ref = v.Timestamp, v.Timestamp
				item.CPUPct, item.MemPct, item.SwapPct, item.DiskPct, item.InodesPct = v.CPUPct, v.MemPct, v.SwapPct, v.DiskPct, v.InodesPct
				item.NetRxBps, item.NetTxBps, item.Containers = v.NetRxBps, v.NetTxBps, len(v.Containers)
			}
			item.Offline = now.Sub(ref) > agentHostOfflineAfter
			out = append(out, item)
		}
	}
	return out, nil
}

// Hosts is GET /api/v1/agent/hosts?project.
func (a *AgentAPI) Hosts(w http.ResponseWriter, r *http.Request) {
	ag := agentOf(r)
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	hosts, err := a.agentHosts(r, ag, projects, a.now().UTC())
	if err != nil {
		agentFail(w, agentInternal(err))
		return
	}
	if hosts == nil {
		hosts = []agentHostJSON{}
	}
	auth.SetAgentAuditRows(r.Context(), len(hosts))
	writeAgentJSON(w, r, map[string]any{"hosts": hosts})
}
