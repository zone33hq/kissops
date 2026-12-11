// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/metrics"
)

// HostsMetaStore is the slice of MetaStore the hosts page needs.
type HostsMetaStore interface {
	ChromeMetaStore
	ListHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.Host, error)
	ListProjectHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (domain.ProjectHostView, error)
	GetHost(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentID string) (*domain.Host, error)
	ListIngestTokens(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.IngestToken, error)
	ListLinkedHostsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.Host, error)
	ListProjectLinksForHost(ctx context.Context, orgID domain.OrgID, agentID string) ([]domain.ProjectID, error)
	LinkHostToProject(ctx context.Context, orgID domain.OrgID, agentID string, projectID domain.ProjectID) error
	UnlinkHostFromProject(ctx context.Context, orgID domain.OrgID, agentID string, projectID domain.ProjectID) error
	HostLineage(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentID string) ([]domain.HostInstance, error)
	ForgetHost(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentID string) error
}

// HostsEventStore is the slice of EventStore the hosts page needs to render
// the latest CPU/Mem/Disk numbers + RAID badge.
type HostsEventStore interface {
	ListLatestVitals(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.HostVitalsLatest, error)
	ListLatestVitalsForAgents(ctx context.Context, orgID domain.OrgID, agentIDs []string) ([]domain.HostVitalsLatest, error)
	LatestHardwarePerHost(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (map[string]*domain.HardwareCheck, error)
	QueryHostSamples(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentIDs []string, since, until time.Time) ([]domain.SystemMetric, error)
}

type HostsHandler struct {
	meta   HostsMetaStore
	events HostsEventStore
	tmpl   map[string]*template.Template
	now    func() time.Time // wall clock; tests pin it
}

func NewHostsHandler(meta HostsMetaStore, events HostsEventStore, tmpl map[string]*template.Template) *HostsHandler {
	return &HostsHandler{meta: meta, events: events, tmpl: tmpl, now: time.Now}
}

// hostRow is the per-row view-model for the table.
type hostRow struct {
	domain.Host
	HasMetrics      bool
	LastSampleAt    time.Time
	StaleSeconds    int    // seconds since last metrics sample
	StaleClass      string // "ok" | "warn" | "crit"
	CPUPct          float64
	MemPct          float64
	SwapPct         float64
	DiskPct         float64
	InodesPct       float64
	NetRxBps        float64
	NetTxBps        float64
	Containers      []domain.DockerContainer
	ContainerCount  int
	RAIDState       string // "ok" | "degraded" | "n/a"
	UpdatesSecurity int    // -1 = unknown
	UpdatesOther    int    // -1 = unknown
	Linked          bool   // displayed via host_project_links, not owned by current project
}

func (h *HostsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	projectID := domain.ProjectID(r.URL.Query().Get("project"))
	projects := VisibleProjectsFromContext(r.Context())
	if projects == nil {
		projects, _ = h.meta.ListProjects(r.Context(), orgID)
	}

	// No project selected means "all projects", and it used to silently mean
	// "whatever project happens to be first" — so the page rendered "No hosts
	// reporting yet" while the very next project in the switcher had a live
	// host. Aggregate instead, deduplicating hosts that several projects link.
	targets := []domain.ProjectID{projectID}
	if projectID == "" {
		targets = targets[:0]
		for _, p := range projects {
			targets = append(targets, p.ID)
		}
	}
	now := h.now().UTC()
	var rows []hostRow
	seen := map[string]bool{}
	for _, pid := range targets {
		for _, row := range h.rowsForProject(r.Context(), orgID, pid, now) {
			if seen[row.AgentID] {
				continue
			}
			seen[row.AgentID] = true
			rows = append(rows, row)
		}
	}

	host := "http://localhost:8080"
	if r.Host != "" {
		host = PublicBaseURL(r)
	}
	installToken := "<token>"
	if projectID != "" {
		tokens, _ := h.meta.ListIngestTokens(r.Context(), orgID, projectID)
		if tok := domain.ActiveServerToken(tokens); tok != nil {
			installToken = tok.Token
		}
	}
	data := map[string]any{
		"User":             uid,
		"UserEmail":        email,
		"OrgID":            orgID,
		"Projects":         projects,
		"CurrentProjectID": string(projectID),
		"Host":             host,
		"InstallToken":     installToken,
		"Hosts":            rows,
	}
	tmpl, ok2 := h.tmpl["hosts_list"]
	if !ok2 {
		http.Error(w, "template not found: hosts_list", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// hostChart bundles one metric's bucketed values into a renderable SVG plus
// summary stats. Values is the raw per-bucket series exposed to the modal's
// JS hover handler via a data-samples attribute. The JS reads it on mousemove
// to render the synced crosshair tooltip across all six charts.
type hostChart struct {
	Label       string
	Unit        string
	Last        float64
	Avg         float64
	Max         float64
	Color       string
	SVG         template.HTML
	SamplesAttr template.HTMLAttr // `data-samples="1.2,3.4,..."` for the JS overlay
}

// containerSeries is one stacked layer in the Docker CPU/Mem chart.
type containerSeries struct {
	Name   string
	Color  string
	Values []float64 // per-bucket value
}

// LinkProject grants additional visibility of a host to another project.
// POST /hosts/{agent_id}/links with form field "project_id".
func (h *HostsHandler) LinkProject(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	agentID := r.PathValue("agent_id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	pid := domain.ProjectID(r.FormValue("project_id"))
	if pid == "" {
		http.Error(w, "project_id required", http.StatusBadRequest)
		return
	}
	if err := h.meta.LinkHostToProject(r.Context(), orgID, agentID, pid); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, r.Header.Get("Referer"), http.StatusSeeOther)
}

// UnlinkProject removes the additional-visibility link.
// POST /hosts/{agent_id}/links/{project_id}/delete
func (h *HostsHandler) UnlinkProject(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	agentID := r.PathValue("agent_id")
	pid := domain.ProjectID(r.PathValue("project_id"))
	if err := h.meta.UnlinkHostFromProject(r.Context(), orgID, agentID, pid); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, r.Header.Get("Referer"), http.StatusSeeOther)
}

// Details serves the host metrics modal fragment.
// GET /hosts/{agent_id}/details?project=<id>&range=24h|7d|14d
//
// Charts cover the host's whole redeploy lineage: every agent install this one
// replaced, with a marker at
// each redeploy and a before/after line for the latest one.
func (h *HostsHandler) Details(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	agentID := r.PathValue("agent_id")
	host := h.resolveHost(w, r, orgID, agentID)
	if host == nil {
		return
	}
	now := h.now().UTC()
	rangeKey, since, bucketSeconds := hostRange(r.URL.Query().Get("range"), now)

	lineage, _ := h.meta.HostLineage(r.Context(), orgID, host.ProjectID, host.AgentID)
	if len(lineage) == 0 {
		lineage = []domain.HostInstance{{AgentID: host.AgentID, FirstSeen: host.FirstSeen, LastSeen: host.LastSeen, ReplacedAt: host.ReplacedAt}}
	}
	ids := make([]string, len(lineage))
	for i, inst := range lineage {
		ids[i] = inst.AgentID
	}
	// The before/after comparison reads the 24h preceding the latest redeploy,
	// which can reach past the chart's left edge; fetch that far and trim.
	latest := latestRedeploy(lineage, since, now)
	fetchSince := since
	if !latest.IsZero() && latest.Add(-24*time.Hour).Before(fetchSince) {
		fetchSince = latest.Add(-24 * time.Hour)
	}
	// Samples live under the host's owning project_id.
	all, _ := h.events.QueryHostSamples(r.Context(), orgID, host.ProjectID, ids, fetchSince, now)
	samples := all
	for len(samples) > 0 && samples[0].Timestamp.Before(since) {
		samples = samples[1:]
	}

	linkedTo, _ := h.meta.ListProjectLinksForHost(r.Context(), orgID, host.AgentID)
	// Only the projects this member can see: the link form and badges must
	// not name a project their scope hides.
	allProjects := VisibleProjectsFromContext(r.Context())
	if allProjects == nil {
		allProjects, _ = h.meta.ListProjects(r.Context(), orgID)
	}
	// Build a quick set of projects this host is already attached to (owner + links).
	attached := map[domain.ProjectID]bool{host.ProjectID: true}
	for _, p := range linkedTo {
		attached[p] = true
	}
	var availableProjects []domain.Project
	for _, p := range allProjects {
		if !attached[p.ID] {
			availableProjects = append(availableProjects, p)
		}
	}
	var linkedProjects []domain.Project
	for _, pid := range linkedTo {
		for _, p := range allProjects {
			if p.ID == pid {
				linkedProjects = append(linkedProjects, p)
				break
			}
		}
	}
	var ownerProject *domain.Project
	for i := range allProjects {
		if allProjects[i].ID == host.ProjectID {
			ownerProject = &allProjects[i]
			break
		}
	}
	buckets := int((now.Sub(since)).Seconds() / float64(bucketSeconds))
	if buckets < 1 {
		buckets = 1
	}
	markers := redeployMarkers(lineage, since, now)

	cpu := bucketAvg(samples, since, bucketSeconds, buckets, func(m *domain.SystemMetric) float64 { return m.CPUPct })
	mem := bucketAvg(samples, since, bucketSeconds, buckets, func(m *domain.SystemMetric) float64 { return m.MemPct })
	disk := bucketAvg(samples, since, bucketSeconds, buckets, func(m *domain.SystemMetric) float64 { return m.DiskPct })
	netRx := bucketAvg(samples, since, bucketSeconds, buckets, func(m *domain.SystemMetric) float64 { return m.NetRxBps })
	netTx := bucketAvg(samples, since, bucketSeconds, buckets, func(m *domain.SystemMetric) float64 { return m.NetTxBps })
	load := bucketAvg(samples, since, bucketSeconds, buckets, func(m *domain.SystemMetric) float64 { return m.LoadAvg1 })

	charts := []hostChart{
		makeChart("CPU", "%", cpu, "#818cf8", markers),
		makeChart("Memory", "%", mem, "#22d3ee", markers),
		makeChart("Disk", "%", disk, "#facc15", markers),
		makeChart("Net RX", "B/s", netRx, "#34d399", markers),
		makeChart("Net TX", "B/s", netTx, "#f472b6", markers),
		makeChart("Load 1m", "", load, "#a78bfa", markers),
	}

	// 7-day delta: compare last 24h average to previous-6-day average. KISS.
	// The baselining anchor is the lineage's oldest first_seen — host age is
	// the binding constraint, not project age, and a redeploy must not start
	// the host's history over.
	delta := computeDelta(samples, now, lineage[0].FirstSeen, rangeKey == "7d")

	containerCPU, containerMem := bucketContainers(samples, since, bucketSeconds, buckets)

	// Time-axis labels and bucket-timestamp CSV for the modal JS hover handler.
	// Five evenly-spaced labels at the bottom (incl. endpoints). Format depends
	// on range: HH:MM for 24h, "MM-DD HH:MM" for 7d and 14d.
	axisLabels := buildAxisLabels(since, now, rangeKey)
	//nolint:gosec // G203: attribute value is a CSV of integer timestamps
	bucketTSAttr := template.HTMLAttr(`data-bucket-ts="` + bucketTimestampsCSV(since, bucketSeconds, buckets) + `"`)

	// A replaced host still renders, with a banner pointing at its successor.
	var successorLabel string
	if host.ReplacedBy != "" {
		successorLabel = shortAgentID(host.ReplacedBy)
		if succ, _ := h.meta.GetHost(r.Context(), orgID, host.ProjectID, host.ReplacedBy); succ != nil && succ.Hostname != "" {
			successorLabel = succ.Hostname + " · " + successorLabel
		}
	}

	data := map[string]any{
		"Host":              host,
		"SuccessorLabel":    successorLabel,
		"CanForget":         canForget(r.Context(), orgID),
		"OwnerProject":      ownerProject,
		"LinkedProjects":    linkedProjects,
		"AvailableProjects": availableProjects,
		"Range":             rangeKey,
		"Charts":            charts,
		"Markers":           markers,
		"Redeploy":          compareRedeploy(all, latest, now),
		"Delta":             delta,
		"ContainerCPU":      containerCPU,
		"ContainerMem":      containerMem,
		"ContainerWidth":    520,
		"ContainerHeight":   80,
		"AxisLabels":        axisLabels,
		"BucketTSAttr":      bucketTSAttr,
	}
	tmpl, ok := h.tmpl["hosts_list"]
	if !ok {
		http.Error(w, "template not found: hosts_list", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "_host_modal", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// Forget deletes a host that is gone for good, with its redeploy lineage and
// project links. POST /hosts/{agent_id}/forget. Metric rows are left to
// retention. A host that reports again after this simply registers anew.
func (h *HostsHandler) Forget(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	host := h.resolveHost(w, r, orgID, r.PathValue("agent_id"))
	if host == nil {
		return
	}
	// Forgetting deletes the owning project's rows. Seeing a host through a
	// link into a visible project is display only and does not grant that.
	if DenyHiddenProject(w, r.Context(), host.ProjectID) {
		return
	}
	if err := h.meta.ForgetHost(r.Context(), orgID, host.ProjectID, host.AgentID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		slog.Error("hosts: forget failed", "org", orgID, "project", host.ProjectID, "host", host.AgentID, "err", err)
		http.Error(w, "could not forget host", http.StatusInternalServerError)
		return
	}
	dest := "/hosts"
	if pid := CurrentProjectIDFromContext(r.Context()); pid != "" {
		dest += "?project=" + url.QueryEscape(string(pid))
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// resolveHost finds agentID for the caller, writing a 404 and returning nil
// when it cannot. The host may be owned by a different project (linked in
// here), so the current project is tried first and then every project of the
// org, since GetHost takes a (project_id, agent_id) tuple. A project-scoped
// member only reaches a host owned by, or linked into, a project they see:
// the URL names the host, not a project, so ChromeMiddleware cannot refuse it.
func (h *HostsHandler) resolveHost(w http.ResponseWriter, r *http.Request, orgID domain.OrgID, agentID string) *domain.Host {
	ctx := r.Context()
	pid := CurrentProjectIDFromContext(ctx)
	if pid == "" {
		pid = domain.ProjectID(r.URL.Query().Get("project"))
		if DenyHiddenProject(w, ctx, pid) {
			return nil
		}
	}
	var host *domain.Host
	if pid != "" {
		host, _ = h.meta.GetHost(ctx, orgID, pid, agentID)
	}
	if host == nil {
		projects, _ := h.meta.ListProjects(ctx, orgID)
		for _, p := range projects {
			if h2, _ := h.meta.GetHost(ctx, orgID, p.ID, agentID); h2 != nil {
				host = h2
				break
			}
		}
	}
	if host == nil || !hostVisible(ctx, host, h.meta) {
		http.NotFound(w, r)
		return nil
	}
	return host
}

func hostVisible(ctx context.Context, host *domain.Host, meta HostsMetaStore) bool {
	allow := AllowedProjectIDsFromContext(ctx)
	if allow == nil {
		return true
	}
	visible := make(map[domain.ProjectID]bool, len(allow))
	for _, id := range allow {
		visible[id] = true
	}
	if visible[host.ProjectID] {
		return true
	}
	links, _ := meta.ListProjectLinksForHost(ctx, host.OrgID, host.AgentID)
	for _, p := range links {
		if visible[p] {
			return true
		}
	}
	return false
}

// shortAgentID is the first block of an agent UUID, enough to tell two
// installs of one hostname apart.
func shortAgentID(id string) string {
	if i := strings.IndexByte(id, '-'); i > 0 {
		return id[:i]
	}
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// canForget mirrors the route's role gate (responder and above) so the modal
// only offers the button to people it will work for.
func canForget(ctx context.Context, orgID domain.OrgID) bool {
	ms, _ := auth.MembershipsFromContext(ctx)
	for _, m := range ms {
		if m.OrgID == orgID {
			return domain.RoleRank(m.Role) >= domain.RoleRank(domain.RoleResponder)
		}
	}
	return false
}

// hostRange maps the ?range= value to its window and bucket size. 14d is the
// default metrics retention, so it spans every redeploy the store still has.
func hostRange(key string, now time.Time) (string, time.Time, int64) {
	switch key {
	case "7d":
		return key, now.Add(-7 * 24 * time.Hour), 3600 // 168 points
	case "14d":
		return key, now.Add(-14 * 24 * time.Hour), 3600 // 336 points
	default:
		return "24h", now.Add(-24 * time.Hour), 300 // 288 points
	}
}

// chartMarker is one redeploy drawn on the host charts: Frac is its position
// across the chart width (0 = since, 1 = now).
type chartMarker struct {
	Frac  float64
	At    time.Time
	Label string
}

// redeployMarkers returns one marker per redeploy (a lineage instance's
// ReplacedAt) inside the (since, now] window, oldest first.
func redeployMarkers(lineage []domain.HostInstance, since, now time.Time) []chartMarker {
	span := now.Sub(since)
	if span <= 0 {
		return nil
	}
	var out []chartMarker
	seen := map[time.Time]bool{}
	for _, inst := range lineage {
		at := inst.ReplacedAt
		if at.IsZero() || !at.After(since) || at.After(now) || seen[at] {
			continue
		}
		seen[at] = true
		out = append(out, chartMarker{
			Frac:  float64(at.Sub(since)) / float64(span),
			At:    at,
			Label: "redeployed · " + at.UTC().Format("2006-01-02 15:04"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// latestRedeploy is the most recent redeploy inside the chart window, zero
// when there is none.
func latestRedeploy(lineage []domain.HostInstance, since, now time.Time) time.Time {
	var at time.Time
	for _, m := range redeployMarkers(lineage, since, now) {
		at = m.At
	}
	return at
}

// redeployMetric is one "before→after" pair on the host modal's redeploy line.
type redeployMetric struct {
	Label  string
	Before float64
	After  float64
	State  domain.DeltaState
}

type redeployCompare struct {
	Show    bool
	At      time.Time
	Metrics []redeployMetric
}

// compareRedeploy averages CPU/Mem/Swap/Disk over the 24h before the redeploy
// at `at` and over the time since (capped at 24h). Hidden when there is no
// redeploy, when less than an hour has passed since it, or when either side
// has no samples: an average of a few minutes is noise, not an answer to "did
// the deploy make it worse?".
func compareRedeploy(samples []domain.SystemMetric, at, now time.Time) redeployCompare {
	if at.IsZero() || now.Sub(at) < time.Hour {
		return redeployCompare{}
	}
	beforeFrom, afterTo := at.Add(-24*time.Hour), at.Add(24*time.Hour)
	if afterTo.After(now) {
		afterTo = now
	}
	fields := []struct {
		label string
		get   func(*domain.SystemMetric) float64
	}{
		{"CPU", func(m *domain.SystemMetric) float64 { return m.CPUPct }},
		{"Mem", func(m *domain.SystemMetric) float64 { return m.MemPct }},
		{"Swap", func(m *domain.SystemMetric) float64 { return m.SwapPct }},
		{"Disk", func(m *domain.SystemMetric) float64 { return m.DiskPct }},
	}
	before := make([][]float64, len(fields))
	after := make([][]float64, len(fields))
	for i := range samples {
		s := &samples[i]
		var into [][]float64
		switch {
		case !s.Timestamp.Before(beforeFrom) && s.Timestamp.Before(at):
			into = before
		case !s.Timestamp.Before(at) && s.Timestamp.Before(afterTo):
			into = after
		default:
			continue
		}
		for f := range fields {
			into[f] = append(into[f], fields[f].get(s))
		}
	}
	if len(before[0]) == 0 || len(after[0]) == 0 {
		return redeployCompare{}
	}
	c := redeployCompare{Show: true, At: at}
	for f := range fields {
		b, a := avgF(before[f]), avgF(after[f])
		c.Metrics = append(c.Metrics, redeployMetric{Label: fields[f].label, Before: b, After: a, State: classifyDelta(a, b).State})
	}
	return c
}

func bucketAvg(samples []domain.SystemMetric, since time.Time, bucketSeconds int64, buckets int, get func(*domain.SystemMetric) float64) []float64 {
	sums := make([]float64, buckets)
	counts := make([]int, buckets)
	for i := range samples {
		idx := int(samples[i].Timestamp.Sub(since).Seconds() / float64(bucketSeconds))
		if idx < 0 || idx >= buckets {
			continue
		}
		sums[idx] += get(&samples[i])
		counts[idx]++
	}
	out := make([]float64, buckets)
	for i := range out {
		if counts[i] > 0 {
			out[i] = sums[i] / float64(counts[i])
		}
	}
	return out
}

func makeChart(label, unit string, values []float64, color string, markers []chartMarker) hostChart {
	c := hostChart{Label: label, Unit: unit, Color: color}
	if len(values) > 0 {
		c.Last = values[len(values)-1]
		var sum, max float64
		var nonZero int
		for _, v := range values {
			if v > 0 {
				nonZero++
			}
			sum += v
			if v > max {
				max = v
			}
		}
		if nonZero > 0 {
			c.Avg = sum / float64(nonZero)
		}
		c.Max = max
	}
	// Render the SVG directly from float values (preserves precision and
	// adds the faint max-line guide). The legacy uint32 path used to lose
	// sub-unit resolution on metrics like Load 1m (0.2 → 0).
	c.SVG = metrics.SparklineFloatSVGMarked(values, 520, 60, color, unit, true, markerFracs(markers))
	//nolint:gosec // G203: attribute value is a CSV of formatted floats
	c.SamplesAttr = template.HTMLAttr(`data-samples="` + floatCSV(values) + `"`)
	return c
}

func markerFracs(ms []chartMarker) []float64 {
	if len(ms) == 0 {
		return nil
	}
	out := make([]float64, len(ms))
	for i, m := range ms {
		out[i] = m.Frac
	}
	return out
}

// floatCSV serializes a float slice as a comma-separated decimal string
// suitable for embedding in an HTML data-attribute. Three decimals is enough
// for the modal's hover tooltip (% values rendered to one decimal anyway) and
// keeps the payload small even for 7d/288-bucket Load charts.
func floatCSV(xs []float64) string {
	if len(xs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(xs) * 8)
	for i, v := range xs {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%.3f", v)
	}
	return sb.String()
}

// metricDelta is the per-metric week-over-week comparison rendered in the
// host modal's "7d Δ" line. State decides which color (and which empty-state
// copy) the template uses; Pct is only read when State is stable/up/down.
type metricDelta struct {
	State domain.DeltaState
	Pct   float64
}

type deltaStats struct {
	CPU              metricDelta
	Mem              metricDelta
	Disk             metricDelta
	Baselining       bool   // true when the whole modal should hide the per-metric row in favor of one line
	BaselineProgress string // "3d / 7d"; only populated when Baselining
	Show             bool   // false on 24h range — the "7d Δ" line is meaningless then
}

// computeDelta classifies CPU/Mem/Disk week-over-week using the same DeltaState
// machine as endpoints. baseliningSince is the host's first_seen (or project
// created_at — whichever the caller picked) and decides whether we have
// enough history for the comparison at all. range7d says whether the caller
// is rendering the 7-day view (the only range where this comparison is
// meaningful — on 24h, "prior" is by definition empty).
func computeDelta(samples []domain.SystemMetric, now, baseliningSince time.Time, range7d bool) deltaStats {
	if !range7d {
		return deltaStats{Show: false}
	}
	d := deltaStats{Show: true}
	if IsBaselining(baseliningSince, now) {
		d.Baselining = true
		d.BaselineProgress = BaselineProgress(baseliningSince, now)
		// Still set per-metric states so a template that bypasses the
		// Baselining branch (or future tests) doesn't read zero-valued enums.
		d.CPU.State = domain.DeltaBaselining
		d.Mem.State = domain.DeltaBaselining
		d.Disk.State = domain.DeltaBaselining
		return d
	}
	cutoff := now.Add(-24 * time.Hour)
	var (
		recent, prior       []float64
		recentMem, priorMem []float64
		priorDisk           []float64
	)
	for i := range samples {
		s := &samples[i]
		if s.Timestamp.After(cutoff) {
			recent = append(recent, s.CPUPct)
			recentMem = append(recentMem, s.MemPct)
		} else {
			prior = append(prior, s.CPUPct)
			priorMem = append(priorMem, s.MemPct)
			priorDisk = append(priorDisk, s.DiskPct)
		}
	}
	d.CPU = classifyDelta(avgF(recent), avgF(prior))
	d.Mem = classifyDelta(avgF(recentMem), avgF(priorMem))
	// Disk uses the LATEST sample (not avg) because Disk is monotonic on
	// healthy hosts — a +N% delta on disk really means "disk grew by N%
	// over the week," not "disk was higher on average this week."
	var diskLatest float64
	if len(samples) > 0 {
		diskLatest = samples[len(samples)-1].DiskPct
	}
	d.Disk = classifyDelta(diskLatest, avgF(priorDisk))
	return d
}

// buildAxisLabels returns 5 evenly-spaced time labels (left to right) for the
// host modal's bottom time axis. Format depends on the modal range so the
// 24h view stays compact ("18:00") while the 7d and 14d views still resolve
// to the day ("05-15 12:00").
func buildAxisLabels(since, until time.Time, rangeKey string) []string {
	const n = 5
	out := make([]string, n)
	dur := until.Sub(since)
	layout := "15:04"
	if rangeKey != "24h" {
		layout = "01-02 15:04"
	}
	for i := 0; i < n; i++ {
		t := since.Add(time.Duration(int64(dur) * int64(i) / int64(n-1)))
		out[i] = t.Format(layout)
	}
	return out
}

// bucketTimestampsCSV emits per-bucket unix-second timestamps for the JS
// hover handler so it can map a mouse-x to a real wall-clock time. We pick
// the *center* of each bucket (since + bucketSeconds*(i+0.5)) so the tooltip
// shows a sensible "around 14:32" instead of "14:30 sharp" — bucket
// granularity is 5min/24h or 1h/7d.
func bucketTimestampsCSV(since time.Time, bucketSeconds int64, buckets int) string {
	if buckets <= 0 || bucketSeconds <= 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(buckets * 12)
	startUnix := since.Unix()
	for i := 0; i < buckets; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		ts := startUnix + bucketSeconds*int64(i) + bucketSeconds/2
		fmt.Fprintf(&sb, "%d", ts)
	}
	return sb.String()
}

func avgF(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	var s float64
	for _, v := range xs {
		s += v
	}
	return s / float64(len(xs))
}

// classifyDelta turns a (current, baseline) pair into the DeltaState the
// template renders. baseline == 0 means "we had data points but they were all
// zero" — for CPU/Mem/Disk that's effectively "no traffic" so we treat it as
// no_baseline rather than dividing by zero and emitting a fake number.
func classifyDelta(current, baseline float64) metricDelta {
	if baseline <= 0 {
		return metricDelta{State: domain.DeltaNoBaseline}
	}
	pct := (current - baseline) / baseline * 100
	switch {
	case pct >= 10:
		return metricDelta{State: domain.DeltaUp, Pct: pct}
	case pct <= -10:
		return metricDelta{State: domain.DeltaDown, Pct: pct}
	default:
		return metricDelta{State: domain.DeltaStable, Pct: pct}
	}
}

// bucketContainers returns two stacked-area chart payloads (CPU%, Mem%) where
// each layer = one container name. Containers with no samples in the window
// are skipped.
func bucketContainers(samples []domain.SystemMetric, since time.Time, bucketSeconds int64, buckets int) (template.HTML, template.HTML) {
	cpuByName := map[string][]float64{}
	memByName := map[string][]float64{}
	cpuCount := map[string][]int{}
	memCount := map[string][]int{}
	for i := range samples {
		idx := int(samples[i].Timestamp.Sub(since).Seconds() / float64(bucketSeconds))
		if idx < 0 || idx >= buckets {
			continue
		}
		for _, c := range samples[i].Containers {
			if _, ok := cpuByName[c.Name]; !ok {
				cpuByName[c.Name] = make([]float64, buckets)
				memByName[c.Name] = make([]float64, buckets)
				cpuCount[c.Name] = make([]int, buckets)
				memCount[c.Name] = make([]int, buckets)
			}
			cpuByName[c.Name][idx] += c.CPUPct
			cpuCount[c.Name][idx]++
			memByName[c.Name][idx] += c.MemPct
			memCount[c.Name][idx]++
		}
	}
	for name := range cpuByName {
		for i := range cpuByName[name] {
			if cpuCount[name][i] > 0 {
				cpuByName[name][i] /= float64(cpuCount[name][i])
			}
			if memCount[name][i] > 0 {
				memByName[name][i] /= float64(memCount[name][i])
			}
		}
	}
	names := make([]string, 0, len(cpuByName))
	for n := range cpuByName {
		names = append(names, n)
	}
	sort.Strings(names)
	palette := []string{"#818cf8", "#22d3ee", "#facc15", "#34d399", "#f472b6", "#a78bfa", "#fb923c", "#60a5fa"}
	cpuSeries := make([]containerSeries, 0, len(names))
	memSeries := make([]containerSeries, 0, len(names))
	for i, n := range names {
		color := palette[i%len(palette)]
		cpuSeries = append(cpuSeries, containerSeries{Name: n, Color: color, Values: cpuByName[n]})
		memSeries = append(memSeries, containerSeries{Name: n, Color: color, Values: memByName[n]})
	}
	return stackedSVG(cpuSeries, 520, 80), stackedSVG(memSeries, 520, 80)
}

// stackedSVG renders a simple stacked area chart in inline SVG. Bars are
// drawn as rectangles for KISS — no need for path math.
//
//nolint:gosec // G203: only numbers and the constant palette reach the markup
func stackedSVG(series []containerSeries, w, h int) template.HTML {
	if len(series) == 0 {
		return template.HTML(`<svg width="520" height="80"><text x="10" y="30" fill="#475569" font-size="11">No container samples in window.</text></svg>`)
	}
	n := len(series[0].Values)
	if n == 0 {
		return template.HTML(`<svg width="520" height="80"></svg>`)
	}
	totals := make([]float64, n)
	var max float64
	for _, s := range series {
		for i, v := range s.Values {
			totals[i] += v
			if totals[i] > max {
				max = totals[i]
			}
		}
	}
	if max <= 0 {
		max = 1
	}
	bw := float64(w) / float64(n)
	var b []byte
	b = append(b, []byte(fmtSVGOpen(w, h))...)
	for i := 0; i < n; i++ {
		var stacked float64
		for _, s := range series {
			v := s.Values[i]
			if v <= 0 {
				continue
			}
			x := float64(i) * bw
			y := float64(h) - (stacked+v)/max*float64(h)
			height := v / max * float64(h)
			b = append(b, []byte(rect(x, y, bw, height, s.Color))...)
			stacked += v
		}
	}
	b = append(b, []byte(`</svg>`)...)
	return template.HTML(b)
}

func fmtSVGOpen(w, h int) string {
	return fmt.Sprintf(`<svg width="%d" height="%d" viewBox="0 0 %d %d" preserveAspectRatio="none">`, w, h, w, h)
}

func rect(x, y, w, h float64, fill string) string {
	return fmt.Sprintf(`<rect x="%.2f" y="%.2f" width="%.2f" height="%.2f" fill="%s" opacity="0.85"/>`,
		x, y, w+0.5, h, fill)
}

// LinkedAgentIDs lists the agent ids a project sees by link rather than
// ownership. Their vitals are stored under the owning project, so every caller
// that renders metrics for a project has to fetch these by agent id.
func LinkedAgentIDs(v domain.ProjectHostView) []string {
	if len(v.LinkedIDs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(v.LinkedIDs))
	for _, h := range v.Hosts {
		if v.LinkedIDs[h.AgentID] {
			ids = append(ids, h.AgentID)
		}
	}
	return ids
}

// rowsForProject builds the host table rows one project can see: the hosts it
// owns plus the ones linked into it, with vitals and hardware checks attached.
func (h *HostsHandler) rowsForProject(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) []hostRow {
	view, _ := h.meta.ListProjectHosts(ctx, orgID, pid)
	hosts, linkedSet := view.Hosts, view.LinkedIDs

	// Vitals for owned hosts come via project; a linked host's metrics live
	// under its OWNING project, so those have to be fetched by agent id.
	latest, _ := h.events.ListLatestVitals(ctx, orgID, pid)
	if ids := LinkedAgentIDs(view); len(ids) > 0 {
		extra, _ := h.events.ListLatestVitalsForAgents(ctx, orgID, ids)
		latest = append(latest, extra...)
	}
	hw, _ := h.events.LatestHardwarePerHost(ctx, orgID, pid)

	vitalsByAgent := map[string]domain.HostVitalsLatest{}
	for _, v := range latest {
		vitalsByAgent[v.AgentID] = v
	}

	var rows []hostRow
	for _, host := range hosts {
		row := hostRow{
			Host:            host,
			UpdatesSecurity: host.SecurityUpdatesPending,
			UpdatesOther:    host.OtherUpdatesPending,
			Linked:          linkedSet[host.AgentID],
		}
		if v, ok := vitalsByAgent[host.AgentID]; ok {
			row.HasMetrics = true
			row.LastSampleAt = v.Timestamp
			row.CPUPct = v.CPUPct
			row.MemPct = v.MemPct
			row.SwapPct = v.SwapPct
			row.DiskPct = v.DiskPct
			row.InodesPct = v.InodesPct
			row.NetRxBps = v.NetRxBps
			row.NetTxBps = v.NetTxBps
			row.Containers = v.Containers
			row.ContainerCount = len(v.Containers)
		}
		ref := row.LastSampleAt
		if ref.IsZero() {
			ref = host.LastSeen
		}
		age := now.Sub(ref)
		row.StaleSeconds = int(age.Seconds())
		switch {
		case age <= 5*time.Minute:
			row.StaleClass = "ok"
		case age <= 15*time.Minute:
			row.StaleClass = "warn"
		default:
			row.StaleClass = "crit"
		}
		if check, ok := hw[host.AgentID]; ok {
			if check.Degraded() {
				row.RAIDState = "degraded"
			} else if len(check.MDRaids) > 0 || len(check.ZPools) > 0 {
				row.RAIDState = "ok"
			} else {
				row.RAIDState = "n/a"
			}
		} else {
			row.RAIDState = "n/a"
		}
		rows = append(rows, row)
	}
	return rows
}
