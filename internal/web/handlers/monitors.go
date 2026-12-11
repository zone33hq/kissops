// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"fmt"
	"html/template"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/probes"
)

type MonitorsHandler struct {
	meta   domain.MetaStore
	events domain.PingStore
	status domain.StatusStore
	tmpl   map[string]*template.Template
}

func NewMonitorsHandler(meta domain.MetaStore, events domain.PingStore, status domain.StatusStore, tmpl map[string]*template.Template) *MonitorsHandler {
	return &MonitorsHandler{meta: meta, events: events, status: status, tmpl: tmpl}
}

type monitorRow struct {
	domain.PingMonitor
	LastPing        *time.Time
	LastStatus      string
	LastDurationMS  int64 // uptime probe latency from PingEvent.DurationMS
	State           MonitorState
	WiredComponents int    // count of status-page components that link this monitor
	TLSDays         int    // remaining days; negative = expired; 0 with TLSExpiresAt==nil means N/A
	TLSColor        string // "ok" | "warn" | "crit" | "" (N/A)
	// Sparkline is an inline SVG <polyline points="…"> body summarising the
	// last 24h of probe latency for uptime monitors. Empty string means "no
	// data" (no successful probes in window) — template renders a muted "—".
	Sparkline string
	// OpenAlertID is non-empty when this monitor currently has an unresolved
	// alert linked to it. Used to render an inline "alert open" pill that
	// links back to the alert detail page — gives the red dot a verb.
	OpenAlertID domain.AlertID
	// Target is the generic-kind probe target (e.g. "db.internal:5432" for
	// tcp, "A example.com" for dns), rendered monospace in place of the URL
	// link the HTTP form shows. Empty for kind "uptime" with a valid config —
	// the template falls back to the .URL anchor in that case — and carries
	// "kind unavailable" or the kind's own Validate error message otherwise
	// (see KindUnavailable / ConfigInvalid).
	Target string
	// Detail is the last ping event's Detail, shown under the status only
	// while the row is down (a timeout, an unexpected answer, ...).
	Detail string
	// Active mirrors domain.IsActiveMonitorKind(Kind): true for every
	// actively-probed kind (uptime, tcp, dns, ...), false for cron. Drives
	// which of the two sections on the Monitors page a row lands in.
	Active bool
	// KindUnavailable is true when Active but the kind isn't registered in
	// this binary (e.g. a monitor created on a build with more kinds than
	// this one has). The runner skips these; the list still shows them,
	// grouped with the other active rows, with Target = "kind unavailable".
	KindUnavailable bool
	// Uptime90 is measured availability over the last 90 days, read from the
	// daily rollup — "99.96%", or empty when this monitor has no samples in
	// the window or is not an actively-probed kind. Latency90d is the same
	// window's shape for the sparkline tooltip: "p50 90ms · p95 ≤250ms (90d)".
	//
	// Named "90d", not "24h": this used to be called Latency24h although it
	// was always filled from fillUptime90's 90-day window — a name that lied
	// about what the field held. See the 2026-10-07 uptime UI revamp spec.
	Uptime90   string
	Uptime90OK bool // false when a target is set and the window missed it
	Latency90d string
	// P95MS is the exact 95th-percentile latency, in ms, computed from the
	// raw 24h ping events already fetched for Sparkline (ListPingEventsSince)
	// — no buckets, no extra query, unlike Latency90d's rollup-bucket upper
	// bound. HasP95 is false when there is no successful probe in the 24h
	// window to rank (never pinged, or every recent probe failed).
	P95MS  int64
	HasP95 bool
	// StateDuration is how long the row has held its current State, e.g.
	// "down 14m" instead of "45s ago (fail)" — the exact timestamp moves to
	// the row's hover (LastPing's title attribute). Computed from the same
	// 24h events as P95MS: the contiguous run of matching ping statuses
	// ending at LastPing. A trailing "+" means the run fills the whole 24h
	// window fetched, so the true start may be further back than that.
	// Empty for MonitorWaiting — nothing has happened yet to time.
	StateDuration string
	// ConfigInvalid is true when the kind IS registered but its own Validate
	// rejects the stored config (row.Target then carries the message) — a
	// method the API/form no longer lets through, but an old row or a
	// hand-edited apply.yaml could still carry. Tick's Validate-before-queue
	// check skips these the same way it skips an unregistered kind; this is
	// the list surfacing why, in place of "kind unavailable".
	ConfigInvalid bool
}

func (h *MonitorsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	currentPID := CurrentProjectIDFromContext(r.Context())
	var mons []domain.PingMonitor
	if currentPID != "" {
		mons, _ = h.meta.ListPingMonitorsForProject(r.Context(), orgID, currentPID)
	} else {
		mons, _ = h.meta.ListPingMonitors(r.Context(), orgID)
	}
	now := time.Now().UTC()
	// One rollup query for the whole page, not one per monitor: a 25-monitor
	// on-prem list would otherwise issue 25 window queries per render.
	windows, err := h.events.UptimeWindowsForOrg(r.Context(), orgID, now.AddDate(0, 0, -89), now)
	if err != nil {
		windows = nil
	}
	rows := make([]monitorRow, 0, len(mons))
	for _, m := range mons {
		row := monitorRow{PingMonitor: m}
		last, err := h.events.LastPing(r.Context(), orgID, m.ID)
		if err != nil {
			last = nil
		}
		if last != nil {
			t := last.Timestamp
			row.LastPing = &t
			row.LastStatus = last.Status
			row.LastDurationMS = last.DurationMS
		}
		row.State = MonitorStateOf(m, last, now)
		if h.status != nil {
			if n, err := h.status.CountComponentsForMonitor(r.Context(), orgID, m.ID); err == nil {
				row.WiredComponents = n
			}
		}
		if m.TLSExpiresAt != nil {
			days := int(m.TLSExpiresAt.Sub(now) / (24 * time.Hour))
			row.TLSDays = days
			switch {
			case days < 7:
				row.TLSColor = "crit"
			case days < 30:
				row.TLSColor = "warn"
			default:
				row.TLSColor = "ok"
			}
		}
		row.Active = domain.IsActiveMonitorKind(m.Kind)
		var evts []domain.PingEvent
		if row.Active {
			evts, _ = h.events.ListPingEventsSince(r.Context(), orgID, m.ID, now.Add(-24*time.Hour))
			row.Sparkline = buildSparkline(evts, now)
			row.fillUptime90(windows[m.ID])
			if ms, ok := p95FromEvents(evts); ok {
				row.P95MS = ms
				row.HasP95 = true
			}
		}
		// D4: duration in the current state, not a raw timestamp. evts is nil
		// for a cron row (no 24h fetch happens above — D6 forbids a new
		// per-monitor query), so stateRunStart degrades to "since last ping",
		// which is the best this data supports without one.
		row.StateDuration = rowStateDuration(row.State, m, last, evts, now)
		if row.Active {
			if k, ok := probes.Lookup(m.Kind); ok {
				if err := k.Validate(probes.ConfigFor(m)); err != nil {
					// Same condition Tick's own Validate-before-queue check
					// skips on — the runner never probes this row either, so
					// the list says why instead of just showing it "waiting"
					// forever.
					row.Target = err.Error()
					row.ConfigInvalid = true
				} else if m.Kind != "uptime" {
					row.Target = k.Target(m.Config)
				}
			} else {
				row.Target = "kind unavailable"
				row.KindUnavailable = true
			}
		}
		if row.State == MonitorDown && last != nil {
			row.Detail = last.Detail
		}
		rows = append(rows, row)
	}
	// Fetch open alerts in one go and attach the alert ID to each row whose
	// monitor is currently paging. Best-effort: errors degrade to "no pill".
	if len(rows) > 0 {
		monIDs := make([]domain.PingMonitorID, 0, len(rows))
		for _, row := range rows {
			monIDs = append(monIDs, row.ID)
		}
		if openByMon, err := h.meta.ListOpenAlertsForMonitors(r.Context(), orgID, monIDs); err == nil {
			for i := range rows {
				if a, ok := openByMon[rows[i].ID]; ok {
					rows[i].OpenAlertID = a.ID
				}
			}
		}
	}

	// D4: worst-first. A page that needs scanning to find the broken row is a
	// page that gets scanned at 3am — sort trumps ListPingMonitors' own
	// created_at-DESC order, so a down monitor created first still sorts
	// above an ok one created later. Stable so ties (equal severity) keep the
	// store's own order.
	sort.SliceStable(rows, func(i, j int) bool {
		return monitorStateSeverity(rows[i].State) < monitorStateSeverity(rows[j].State)
	})

	var active, heartbeat []monitorRow
	for _, row := range rows {
		if row.Active {
			active = append(active, row)
		} else {
			heartbeat = append(heartbeat, row)
		}
	}
	projects, _ := h.meta.ListProjects(r.Context(), orgID)

	// Kinds drives the kind-switcher and one generic form per registered
	// kind on the Monitors page. "uptime" keeps its own hand-written form
	// (it predates the registry), so it's excluded here.
	var genericKinds []probes.Kind
	for _, k := range probes.Kinds() {
		if k.Name() != "uptime" {
			genericKinds = append(genericKinds, k)
		}
	}

	host := "http://localhost:8080"
	if r.Host != "" {
		host = PublicBaseURL(r)
	}

	data := map[string]any{
		"User":         uid,
		"UserEmail":    email,
		"OrgID":        orgID,
		"Host":         host,
		"Projects":     projects,
		"ProjectSlugs": ProjectSlugs(projects),
		"Uptime":       active,
		"Cron":         heartbeat,
		"Kinds":        genericKinds,
	}
	tmpl, ok2 := h.tmpl["monitors_list"]
	if !ok2 {
		http.Error(w, "template not found: monitors_list", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func (h *MonitorsHandler) Create(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	every, _ := strconv.Atoi(r.FormValue("expected_every_seconds"))
	if every <= 0 {
		every = 60
	}
	grace, _ := strconv.Atoi(r.FormValue("grace_window_seconds"))
	if grace <= 0 {
		grace = 30
	}
	kind := r.FormValue("kind")
	if kind == "" {
		kind = "cron"
	}
	expStatus, _ := strconv.Atoi(r.FormValue("expected_status"))
	if expStatus == 0 {
		expStatus = 200
	}
	timeoutSec, _ := strconv.Atoi(r.FormValue("timeout_seconds"))
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	if timeoutSec > 30 {
		timeoutSec = 30
	}
	method := r.FormValue("method")
	if method == "" {
		method = "GET"
	}
	// A generic kind (anything but the two that predate the registry) has
	// its own form with cfg_<key> fields and its own Validate — reject an
	// unregistered kind, a literal ${NAME} typed into a field (that syntax
	// belongs to kissops.yaml, not a form a person filled in by hand — see
	// probes.RejectLiteralVarRefs), and a config that otherwise fails the
	// kind's own Validate before ever touching the store, the same
	// 400-with-message contract the JSON API uses.
	var cfg map[string]string
	if kind != "uptime" && kind != "cron" {
		k, ok := probes.Lookup(kind)
		if !ok {
			http.Error(w, "unknown monitor kind "+kind, http.StatusBadRequest)
			return
		}
		cfg = configFromForm(k, r)
		if err := probes.RejectLiteralVarRefs(k.Fields(), cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := k.Validate(cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	mon := &domain.PingMonitor{
		ID:             domain.PingMonitorID("mon_" + randID(12)),
		OrgID:          orgID,
		ProjectID:      domain.ProjectID(r.FormValue("project_id")),
		Name:           r.FormValue("name"),
		Kind:           kind,
		Token:          randID(24),
		ExpectedEvery:  time.Duration(every) * time.Second,
		GraceWindow:    time.Duration(grace) * time.Second,
		URL:            r.FormValue("url"),
		ExpectedStatus: expStatus,
		TimeoutSeconds: timeoutSec,
		Method:         method,
		BodyContains:   strings.TrimSpace(r.FormValue("body_contains")),
		SLOTarget:      sloTargetFromForm(r.FormValue("slo_target")),
		Config:         cfg,
		CreatedAt:      time.Now().UTC(),
	}
	// The uptime form posts "method" (and url, body_contains) as free text
	// (it predates the registry); reject a literal ${NAME} reference (same
	// reasoning as the generic-kind branch above) and a method the runner
	// would refuse forever (httpKind's own Validate — GET, HEAD or POST)
	// before the row is ever stored, the same 400-with-message contract the
	// generic-kind branch above and the JSON API both use.
	if kind == "uptime" {
		if hk, ok := probes.Lookup("uptime"); ok {
			cfg := probes.ConfigFor(*mon)
			if err := probes.RejectLiteralVarRefs(hk.Fields(), cfg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := hk.Validate(cfg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
	}
	if err := h.meta.UpsertPingMonitor(r.Context(), mon); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/monitors", http.StatusSeeOther)
}

func (h *MonitorsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := r.PathValue("id")
	_ = h.meta.DeletePingMonitor(r.Context(), orgID, domain.PingMonitorID(id))
	http.Redirect(w, r, "/monitors", http.StatusSeeOther)
}

// configFromForm reads a generic kind's form fields off r as "cfg_<key>",
// falling back to the field's own Default when the submission left it blank
// (a select always posts something, but a blank optional text input does
// not). Mirrors the "cfg_"+f.Key naming the monitors_list.html generic form
// posts under.
func configFromForm(k probes.Kind, r *http.Request) map[string]string {
	cfg := make(map[string]string, len(k.Fields()))
	for _, f := range k.Fields() {
		v := strings.TrimSpace(r.FormValue("cfg_" + f.Key))
		if v == "" {
			v = f.Default
		}
		cfg[f.Key] = v
	}
	return cfg
}

// buildSparkline summarises 24h of probe events as an SVG <polyline> points
// string. It buckets `evts` into 24 hourly bins ending at `now`, averages the
// duration of non-fail probes in each bin, then renders the line at viewBox
// 80x24. A higher latency = a higher y coordinate (spike up = slower = bad).
// Empty input or all-fail input returns "" — the template then shows "—".
//
// Pure function: takes events + now, returns a string. No I/O. Easy to test.
func buildSparkline(evts []domain.PingEvent, now time.Time) string {
	const (
		bins   = 24
		width  = 80
		height = 24
		yMin   = 2 // top margin: a flat fast line shouldn't touch the top
		yMax   = 22
	)
	if len(evts) == 0 {
		return ""
	}
	binStart := now.Add(-time.Duration(bins) * time.Hour)
	sums := make([]int64, bins)
	counts := make([]int, bins)
	for _, e := range evts {
		if e.Status == "fail" {
			continue
		}
		offset := e.Timestamp.Sub(binStart)
		if offset < 0 {
			continue
		}
		idx := int(offset / time.Hour)
		if idx < 0 || idx >= bins {
			continue
		}
		sums[idx] += e.DurationMS
		counts[idx]++
	}
	// Compute per-bin average; track max for normalization.
	avgs := make([]float64, bins)
	haveAny := false
	var maxAvg float64
	for i := 0; i < bins; i++ {
		if counts[i] == 0 {
			continue
		}
		v := float64(sums[i]) / float64(counts[i])
		avgs[i] = v
		haveAny = true
		if v > maxAvg {
			maxAvg = v
		}
	}
	if !haveAny {
		return ""
	}
	// Back-fill leading empty bins from the first non-empty bin, then
	// forward-fill the rest. A monitor that started 6h ago shouldn't draw a
	// dramatic cliff for hours 0-18; it should just hold the earliest value.
	firstVal := 0.0
	for i := 0; i < bins; i++ {
		if counts[i] > 0 {
			firstVal = avgs[i]
			break
		}
	}
	for i := 0; i < bins; i++ {
		if counts[i] > 0 {
			continue
		}
		if i == 0 {
			avgs[0] = firstVal
		} else {
			avgs[i] = avgs[i-1]
		}
	}
	// Render. x = i * (width / (bins-1)) so we span 0..width inclusive.
	var b strings.Builder
	xStep := float64(width) / float64(bins-1)
	for i := 0; i < bins; i++ {
		var y float64
		if maxAvg <= 0 {
			y = float64(yMax) // flat-at-zero edge case → render at bottom
		} else {
			// Normalize: 0..maxAvg → yMax..yMin (inverted; higher latency = lower y? No:
			// the design says "higher latency = higher y" — we already invert by mapping
			// the higher latency to the **larger** y (which in SVG is further down). So:
			y = float64(yMin) + (avgs[i]/maxAvg)*float64(yMax-yMin)
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", float64(i)*xStep, y)
	}
	return b.String()
}

// fillUptime90 renders the 90-day availability figure for one row.
//
// Empty when the window holds no samples: a monitor created this morning has
// nothing to report, and showing it as 100% would be a claim nobody measured.
// Uptime90OK goes false only when the monitor carries an SLO target and the
// window is under it — without a target there is nothing to be under.
func (row *monitorRow) fillUptime90(w domain.UptimeWindow) {
	if !w.HasData() {
		return
	}
	pct := w.UptimePct()
	row.Uptime90 = fmt.Sprintf("%.2f%%", pct)
	row.Uptime90OK = row.SLOTarget == nil || pct >= *row.SLOTarget
	if w.OKs > 0 {
		row.Latency90d = fmt.Sprintf("p50 %dms · p95 ≤%dms (90d)", w.Percentile(0.5), w.Percentile(0.95))
	}
}

// monitorStateSeverity ranks MonitorState worst-first for the Monitors list's
// sort (D4): down, then late ("degraded"), then unmeasured, then waiting
// (nothing confirmed either way yet), then ok last.
func monitorStateSeverity(s MonitorState) int {
	switch s {
	case MonitorDown:
		return 0
	case MonitorLate:
		return 1
	case MonitorUnmeasured:
		return 2
	case MonitorWaiting:
		return 3
	default: // MonitorOK
		return 4
	}
}

// p95FromEvents computes the exact 95th-percentile latency, in ms, from raw
// ping events: nearest-rank over successful probes' durations, no buckets.
// Used for the Monitors list's p95 column instead of the 90-day rollup's
// bucket-upper-bound Percentile, because the raw samples (ListPingEventsSince,
// already fetched for the sparkline) are exact — an available precise number
// should not be downgraded to a "≤" hedge. ok is false when there is no
// successful sample to rank.
func p95FromEvents(evts []domain.PingEvent) (ms int64, ok bool) {
	durs := make([]int64, 0, len(evts))
	for _, e := range evts {
		if e.Status != "ok" {
			continue
		}
		durs = append(durs, e.DurationMS)
	}
	if len(durs) == 0 {
		return 0, false
	}
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	idx := int(math.Ceil(0.95*float64(len(durs)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(durs) {
		idx = len(durs) - 1
	}
	return durs[idx], true
}

// stateRunStart finds when the monitor's most recent contiguous run of
// last.Status began, scanning backward through evts (which need not be
// sorted). exhausted is true when the run reaches the oldest event still
// matching — the true start may be further back than the window fetched, and
// the caller should say so (a trailing "+") rather than understate how long
// the state has held. With no matching event at all (including evts == nil),
// start is just last.Timestamp — "since last ping" is the best available
// without a second query.
func stateRunStart(evts []domain.PingEvent, last domain.PingEvent) (start time.Time, exhausted bool) {
	sorted := append([]domain.PingEvent(nil), evts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Timestamp.Before(sorted[j].Timestamp) })
	start = last.Timestamp
	for i := len(sorted) - 1; i >= 0; i-- {
		e := sorted[i]
		if e.Timestamp.After(last.Timestamp) {
			continue
		}
		if e.Status != last.Status {
			return start, false
		}
		start = e.Timestamp
		if i == 0 {
			return start, true
		}
	}
	return start, false
}

// rowStateDuration renders how long a row has held `state`, as domain.HumanDur
// ("14m", "3d") — see monitorRow.StateDuration's doc comment for the rules per
// state. MonitorLate is computed from when the row crossed its expected+grace
// window (a fact last/m alone determine); MonitorWaiting has nothing to time
// yet; everything else reads the contiguous ping-status run via stateRunStart.
func rowStateDuration(state MonitorState, m domain.PingMonitor, last *domain.PingEvent, evts []domain.PingEvent, now time.Time) string {
	switch state {
	case MonitorWaiting:
		return ""
	case MonitorLate:
		window := m.ExpectedEvery + m.GraceWindow
		var staleSince time.Time
		if last != nil {
			staleSince = last.Timestamp.Add(window)
		} else {
			staleSince = m.CreatedAt.Add(window)
		}
		if now.Before(staleSince) {
			return ""
		}
		return domain.HumanDur(now.Sub(staleSince))
	default: // MonitorOK, MonitorDown, MonitorUnmeasured
		if last == nil {
			return ""
		}
		start, exhausted := stateRunStart(evts, *last)
		d := domain.HumanDur(now.Sub(start))
		if exhausted {
			d += "+"
		}
		return d
	}
}

// sloTargetFromForm parses the optional SLO target field. Anything that is not
// a percentage in (0, 100] — including the empty string the form posts when
// nobody filled it in — means "no target", which is the honest reading: a
// monitor with no target still reports its measured uptime, just without a
// budget beside it.
func sloTargetFromForm(v string) *float64 {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "%"))
	if v == "" {
		return nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 || f > 100 {
		return nil
	}
	return &f
}
