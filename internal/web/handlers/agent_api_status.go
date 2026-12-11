// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"net/http"
	"sort"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// agentStatusTop is how many items each status section lists.
const agentStatusTop = 5

type agentStatusGroupJSON struct {
	agentGroupJSON
	New           bool   `json:"new"`
	Events24h     uint32 `json:"events_24h"`
	EventsPrev24h uint32 `json:"events_prev_24h"`
}

type agentReleaseJSON struct {
	Release     string    `json:"release"`
	Project     string    `json:"project"`
	FirstSeenAt time.Time `json:"first_seen_at"`
}

// Status is GET /api/v1/agent/status?project: one call to orient. Each
// section appears only when the key holds its signal:
//
//   - alerts: open (and acked) alerts, the count and the 5 most recent;
//   - errors: open groups seen in the last 24h, new ones first, then by
//     events in the last 24h, with the previous 24h beside it so the caller
//     can see a spike; and the newest release seen in 30 days;
//   - monitors: monitors that are late or down;
//   - hosts: hosts offline for 15 minutes or with a disk above 90%.
func (a *AgentAPI) Status(w http.ResponseWriter, r *http.Request) {
	ag, now := agentOf(r), a.now().UTC()
	projects, e := a.agentProjects(r, ag)
	if e != nil {
		agentFail(w, e)
		return
	}
	org, slugs := ag.Principal.Key.OrgID, slugsByID(projects)
	out := map[string]any{"generated_at": now}
	rows := 0

	if ag.Scope.HasSignal(domain.SignalAlerts) {
		active, err := a.statusAlerts(r, org, projects)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		top := make([]agentAlertJSON, 0, agentStatusTop)
		for _, al := range active[:min(agentStatusTop, len(active))] {
			top = append(top, toAgentAlert(al, slugs[al.ProjectID]))
		}
		rows += len(top)
		out["alerts"] = map[string]any{"open": len(active), "top": top}
	}

	if ag.Scope.HasSignal(domain.SignalErrors) {
		groups, release, err := a.statusErrors(r, org, projects, now)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		rows += len(groups)
		section := map[string]any{"groups": groups}
		if release != nil {
			section["last_release"] = release
		}
		out["errors"] = section
	}

	if ag.Scope.HasSignal(domain.SignalMonitors) {
		mons, err := a.agentMonitors(r, ag, projects, now)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		failing := []agentMonitorJSON{}
		for _, m := range mons {
			if m.State == string(MonitorLate) || m.State == string(MonitorDown) {
				failing = append(failing, m)
			}
		}
		rows += len(failing)
		out["monitors"] = map[string]any{"failing": failing}
	}

	if ag.Scope.HasSignal(domain.SignalHosts) {
		hosts, err := a.agentHosts(r, ag, projects, now)
		if err != nil {
			agentFail(w, agentInternal(err))
			return
		}
		attention := []agentHostJSON{}
		for _, h := range hosts {
			if h.Offline || h.DiskPct > agentDiskAttentionPct {
				attention = append(attention, h)
			}
		}
		rows += len(attention)
		out["hosts"] = map[string]any{"attention": attention}
	}

	auth.SetAgentAuditRows(r.Context(), rows)
	writeAgentJSON(w, r, out)
}

// statusAlerts returns the open and acked alerts of projects, most recently
// fired first. It reads each project in scope on its own (I5): filtering the
// org's most recent alerts afterwards let a busy project outside the scope
// push the in-scope ones past the query limit. Each project and status reads
// at most agentAlertsMaxRows alerts, so the count saturates there.
func (a *AgentAPI) statusAlerts(r *http.Request, org domain.OrgID, projects []domain.Project) ([]domain.Alert, error) {
	var active []domain.Alert
	for _, p := range projects {
		for _, status := range []string{"open", "acked"} {
			list, err := a.meta.ListAlertsForProject(r.Context(), org, p.ID, status, 0, agentAlertsMaxRows)
			if err != nil {
				return nil, err
			}
			active = append(active, list...)
		}
	}
	sort.SliceStable(active, func(i, j int) bool { return active[i].LastFiredAt.After(active[j].LastFiredAt) })
	return active, nil
}

func (a *AgentAPI) statusErrors(r *http.Request, org domain.OrgID, projects []domain.Project, now time.Time) ([]agentStatusGroupJSON, *agentReleaseJSON, error) {
	dayAgo := now.Add(-24 * time.Hour)
	groups := []agentStatusGroupJSON{}
	var release *agentReleaseJSON
	for _, p := range projects {
		pid := p.ID
		gs, err := a.events.ListErrorGroups(r.Context(), domain.ErrorGroupQuery{
			OrgID: org, ProjectID: &pid, Status: "open", Since: &dayAgo, Limit: 50,
		})
		if err != nil {
			return nil, nil, err
		}
		keys := make([]string, len(gs))
		for i, g := range gs {
			keys[i] = g.GroupKey
		}
		// Two 24h buckets: [48h ago, 24h ago) and [24h ago, now).
		buckets, err := a.events.BucketErrorsForGroups(r.Context(), org, pid, keys, now.Add(-48*time.Hour), now, 2)
		if err != nil {
			return nil, nil, err
		}
		for _, g := range gs {
			item := agentStatusGroupJSON{agentGroupJSON: toAgentGroup(g, p.Slug), New: g.FirstSeen.After(dayAgo)}
			if b := buckets[g.GroupKey]; len(b) == 2 {
				item.EventsPrev24h, item.Events24h = b[0], b[1]
			}
			groups = append(groups, item)
		}
		rels, err := a.events.ListProjectReleases(r.Context(), org, pid, now.Add(-30*24*time.Hour), 1)
		if err != nil {
			return nil, nil, err
		}
		if len(rels) > 0 && (release == nil || rels[0].FirstSeenAt.After(release.FirstSeenAt)) {
			release = &agentReleaseJSON{Release: rels[0].Release, Project: p.Slug, FirstSeenAt: rels[0].FirstSeenAt}
		}
	}
	sort.SliceStable(groups, func(i, j int) bool {
		gi, gj := groups[i], groups[j]
		if gi.New != gj.New {
			return gi.New
		}
		if gi.Events24h != gj.Events24h {
			return gi.Events24h > gj.Events24h
		}
		return gi.LastSeen.After(gj.LastSeen)
	})
	return groups[:min(agentStatusTop, len(groups))], release, nil
}
