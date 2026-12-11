// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/probes"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type StatusPublicHandler struct {
	meta   domain.MetaStore
	status domain.StatusStore
	tmpl   map[string]*template.Template
}

func NewStatusPublicHandler(meta domain.MetaStore, status domain.StatusStore, tmpl map[string]*template.Template) *StatusPublicHandler {
	return &StatusPublicHandler{meta: meta, status: status, tmpl: tmpl}
}

// resolvedComponent is what the public template sees for one component.
type resolvedComponent struct {
	domain.StatusComponent
	ResolvedStatus string              // operational | degraded | partial_outage | major_outage | under_maintenance
	StatusLabel    string              // human-readable
	StatusClass    string              // CSS color class
	History        []historyCellView   // 90 daily cells
	Monitor        *domain.PingMonitor // nil if unlinked

	// Uptime90 is the measured availability over the 90-day window, summed
	// from the same cells the bar renders — floored to two decimals, so it
	// never claims an SLO it missed. ShowUptime90 is false when there is
	// nothing to claim: an unlinked component, a cron monitor (whose failure
	// mode is silence, which oks/(oks+fails) would read as 100%), or a window
	// with no samples at all.
	ShowUptime90 bool
	Uptime90     string
	Samples90    string
	SLOTarget    string
	BudgetLeft   string
	// Excluded90 names the samples the figure deliberately ignores, in plain
	// words. Printed whenever it is non-empty: a percentage with undisclosed
	// exclusions is worth less than no percentage.
	Excluded90 string
	window90   domain.UptimeWindow

	// DowntimeCaption is "52 min down" — Fails × the monitor's own probe
	// interval (ExpectedEvery), not a constant minute. Shown next to Uptime90
	// whenever that is shown: the percentage says how good, this says how
	// much, in a unit the reader already owns without doing the math.
	DowntimeCaption string
	// AvgLatency is "avg 92 ms" — the window's exact mean (summed from
	// sum_ms), not a bucket percentile, which can only say "≤". Empty when
	// the window has no successful probe to average.
	AvgLatency string
	// LatencySparkline is a 90-point <polyline> of daily average latency
	// rendered under the uptime bar — same mechanism as monitors.go's
	// buildSparkline, adapted to day-granularity input that is already
	// aggregated. Empty when there is no latency to show.
	LatencySparkline string
	// HeartbeatCaption replaces the (would-be-blank) uptime figure for a
	// cron-linked component: "heartbeat · last seen 4 min ago" or
	// "heartbeat · never seen". Cron fails by silence, so oks/(oks+fails)
	// would read 100% for a job that has not run in a month — the one number
	// worse than no number (see fillUptime90's doc comment). Non-empty only
	// when the linked monitor's kind is cron.
	HeartbeatCaption string
}

type historyCellView struct {
	Date   string // YYYY-MM-DD
	Status string // ok | mixed | fail | no_data
	OKs    int
	Fails  int
	// Tooltip is the day's own summary: percentage and p95 when that day has
	// samples, so hovering a cell answers "how bad was it" without a page.
	Tooltip string
}

type pageView struct {
	Page       *domain.StatusPage
	Components []resolvedComponent
	Banner     bannerView
	UpdatedAt  time.Time
	// ShowMethod prints the one-paragraph description of how the figures are
	// computed. True whenever any component publishes one: a number nobody can
	// check is a number nobody should trust.
	ShowMethod bool
}

type bannerView struct {
	Show     bool
	Status   string
	Label    string
	CSSClass string
}

// canonicalPath is the URL a page should be served from, preserving whichever
// of the three representations was asked for.
func canonicalPath(page *domain.StatusPage, r *http.Request) string {
	base := "/status/" + page.Slug + "-" + page.PublicToken
	switch {
	case strings.HasSuffix(r.URL.Path, "/index.json"):
		return base + "/index.json"
	case strings.HasSuffix(r.URL.Path, "/feed.atom"):
		return base + "/feed.atom"
	}
	return base
}

// setUnlistedHeaders is what keeps a capability URL a capability.
//
// noindex stops the link reaching a search index the first time anyone posts
// it. no-referrer stops the token travelling in the Referer header when a
// reader clicks a link in an incident note. A secret URL without both of these
// is only secret until someone uses it.
//
// The Content-Security-Policy is strict because this is the one HTML page an
// anonymous visitor reaches: no script at all, styles from our own origin,
// images from our origin or any https URL (the operator's brand logo), and
// the page cannot be framed, submit a form, or rebase its links. The status
// templates carry no inline script, handler or style, which is what lets the
// policy be this tight; keep it that way.
func setUnlistedHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", StatusPageCSP)
}

// StatusPageCSP is the Content-Security-Policy of every /status/* response.
const StatusPageCSP = "default-src 'none'; style-src 'self'; img-src 'self' https: data:; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// serveError turns loadPage's failures into responses. A stale slug redirects;
// everything else is a 404 that says nothing.
func (h *StatusPublicHandler) serveError(w http.ResponseWriter, r *http.Request, key string, err error) bool {
	if errors.Is(err, errStaleSlug) {
		_, token := splitPublicKey(key)
		if page, perr := h.status.GetStatusPageByPublicToken(r.Context(), token); perr == nil {
			http.Redirect(w, r, canonicalPath(page, r), http.StatusMovedPermanently)
			return true
		}
	}
	http.NotFound(w, r)
	return true
}

func (h *StatusPublicHandler) Page(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	view, err := h.loadPage(r, key)
	if err != nil {
		h.serveError(w, r, key, err)
		return
	}
	tmpl, ok := h.tmpl["status_public"]
	if !ok {
		http.Error(w, "template not found: status_public", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=30")
	setUnlistedHeaders(w)
	if err := tmpl.ExecuteTemplate(w, "base_public", view); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func (h *StatusPublicHandler) JSON(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	view, err := h.loadPage(r, key)
	if err != nil {
		h.serveError(w, r, key, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=30")
	setUnlistedHeaders(w)

	type compOut struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Status      string `json:"status"`
		Mode        string `json:"mode"`
		MonitorKind string `json:"monitor_kind,omitempty"`
		HistoryDays []byte `json:"-"`
	}
	type out struct {
		Slug       string           `json:"slug"`
		Name       string           `json:"name"`
		Status     string           `json:"status"`
		UpdatedAt  time.Time        `json:"updated_at"`
		Components []map[string]any `json:"components"`
	}
	o := out{
		Slug:      view.Page.Slug,
		Name:      view.Page.Name,
		Status:    view.Banner.Status,
		UpdatedAt: view.UpdatedAt,
	}
	for _, c := range view.Components {
		entry := map[string]any{
			"id":     c.ID,
			"name":   c.Name,
			"status": c.ResolvedStatus,
			"mode":   c.StatusMode,
		}
		if c.Monitor != nil {
			entry["monitor_kind"] = c.Monitor.Kind
		}
		// Availability is reported as a number for machines and a string for
		// people, from the same window. samples_90d travels with it: a figure
		// computed from few probes is weak evidence and the consumer gets to
		// see that rather than having to trust the percentage alone.
		if c.ShowUptime90 {
			entry["uptime_90d_pct"] = c.window90.UptimePct()
			entry["samples_90d"] = c.window90.Samples()
			// The exclusions travel with the figure for machines too, so a
			// consumer can audit it rather than trust it.
			entry["excluded_maintenance_90d"] = c.window90.Maintenance
			entry["excluded_unmeasured_90d"] = c.window90.Unmeasured
		}
		o.Components = append(o.Components, entry)
	}
	_ = json.NewEncoder(w).Encode(o)
	_ = compOut{} // silence unused-type
}

// Atom is a minimal feed wrapping the page itself; until incidents land in
// Cut B there are no entries to render. We still emit a valid feed so
// subscribers can wire it up now.
func (h *StatusPublicHandler) Atom(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	view, err := h.loadPage(r, key)
	if err != nil {
		h.serveError(w, r, key, err)
		return
	}
	type feed struct {
		XMLName xml.Name `xml:"feed"`
		XMLNS   string   `xml:"xmlns,attr"`
		Title   string   `xml:"title"`
		ID      string   `xml:"id"`
		Updated string   `xml:"updated"`
	}
	f := feed{
		XMLNS:   "http://www.w3.org/2005/Atom",
		Title:   view.Page.Name + " — Status",
		ID:      "urn:status:" + view.Page.Slug,
		Updated: view.UpdatedAt.UTC().Format(time.RFC3339),
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	setUnlistedHeaders(w)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(f)
}

// splitPublicKey splits the {slug}-{token} path segment on its LAST hyphen.
//
// Last, not first, because slugs contain hyphens routinely ("acme-eu-west")
// while the token never does — it is 40 hex characters. So the tail after the
// final hyphen is unambiguously the token, whatever the slug looks like.
//
// A segment with no hyphen at all is the old bare-slug URL. It yields an empty
// token, which resolves to nothing: the enumeration attempt this change exists
// to defeat.
func splitPublicKey(key string) (slug, token string) {
	i := strings.LastIndex(key, "-")
	if i < 0 {
		return key, ""
	}
	return key[:i], key[i+1:]
}

// errStaleSlug signals that the token resolved but the readable half of the URL
// is out of date, so the caller should redirect rather than render.
var errStaleSlug = errors.New("status: stale slug")

func (h *StatusPublicHandler) loadPage(r *http.Request, key string) (*pageView, error) {
	slug, token := splitPublicKey(key)
	page, err := h.status.GetStatusPageByPublicToken(r.Context(), token)
	if err != nil {
		return nil, err
	}
	if !page.PublicEnabled {
		// 404, not 403: a draft page must not confirm its own existence to
		// someone holding a token for it.
		return nil, domain.ErrNotFound
	}
	if slug != page.Slug {
		// The token is the authority and it checked out, so this is a link
		// shared before a rename — or someone presenting the page under a name
		// that is not its own. Redirecting handles both: old links keep
		// working, and the address bar corrects itself before the reader sees
		// the page. Nothing is disclosed; the requester already had the token.
		return nil, errStaleSlug
	}

	// The slug lookup above ran on the privileged pool, because an anonymous
	// visitor carries no org and there is nothing to scope by until the page
	// itself says which tenant it belongs to. It just did. Everything below —
	// components, their monitors, the history bars — is ordinary tenant data
	// read from the app pool, so the scope has to be bound here or row-level
	// security matches nothing and the page renders empty.
	//
	// Rebinding onto the request rather than threading a context: several of
	// the helpers below take *http.Request, and one assignment covers all of
	// them without a signature change.
	//
	// This is the same handoff every ingest handler makes the moment its token
	// yields an org (tenant.With(r.Context(), tok.OrgID)).
	r = r.WithContext(tenant.With(r.Context(), page.OrgID))

	comps, err := h.status.ListComponents(r.Context(), page.OrgID, page.ID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	resolved := make([]resolvedComponent, 0, len(comps))
	worst := domain.StatusOperational
	for _, c := range comps {
		rc := resolvedComponent{StatusComponent: c}
		var monitor *domain.PingMonitor
		if c.MonitorID != "" {
			if m, err := h.meta.GetPingMonitor(r.Context(), page.OrgID, c.MonitorID); err == nil {
				monitor = m
				rc.Monitor = m
			}
		}
		// The live signal is fetched once and shared: resolveComponentStatus
		// reads its Status, D3's heartbeat caption reads its LastSeen. Skipped
		// for a manual-mode component (its status is fixed and doesn't need a
		// live read) unless the linked monitor is cron, which needs LastSeen
		// for the caption regardless of mode.
		var sig domain.LiveSignal
		if c.StatusMode != domain.StatusModeManual || (monitor != nil && monitor.Kind == "cron") {
			sig, _ = h.status.LiveSignalForComponent(r.Context(), &c, now)
		}
		rc.ResolvedStatus = resolveComponentStatus(&c, sig)
		rc.StatusLabel = statusLabel(rc.ResolvedStatus)
		rc.StatusClass = statusCSS(rc.ResolvedStatus)
		if monitor != nil && monitor.Kind == "cron" {
			rc.HeartbeatCaption = heartbeatCaption(sig, now)
		}
		if monitor != nil {
			cells, err := h.status.HistoryForComponent(r.Context(), &c, monitor, now)
			if err == nil {
				rc.History = make([]historyCellView, 0, len(cells))
				dayWindows := make([]domain.UptimeWindow, 0, len(cells))
				for _, cell := range cells {
					rc.History = append(rc.History, historyCellView{
						Date:    cell.Bucket.Format("2006-01-02"),
						Status:  cell.Status,
						OKs:     cell.OKs,
						Fails:   cell.Fails,
						Tooltip: dayTooltip(cell),
					})
					rc.window90 = sumWindow(rc.window90, cell.Window)
					dayWindows = append(dayWindows, cell.Window)
				}
				rc.fillUptime90(monitor)
				if rc.ShowUptime90 {
					rc.LatencySparkline = buildLatencySparkline(dayWindows)
				}
			}
		}
		if statusSeverity(rc.ResolvedStatus) > statusSeverity(worst) {
			worst = rc.ResolvedStatus
		}
		resolved = append(resolved, rc)
	}
	sort.SliceStable(resolved, func(i, j int) bool { return resolved[i].Position < resolved[j].Position })

	view := &pageView{
		Page:       page,
		Components: resolved,
		UpdatedAt:  now,
	}
	for _, c := range resolved {
		if c.ShowUptime90 {
			view.ShowMethod = true
			break
		}
	}
	if worst != domain.StatusOperational {
		view.Banner = bannerView{
			Show:     true,
			Status:   worst,
			Label:    bannerLabel(worst),
			CSSClass: statusCSS(worst),
		}
	}
	return view, nil
}

// resolveComponentStatus picks the rendered status for a component:
// manual mode → the manually set value; auto mode → the live signal.
// Active-incident overrides land in Cut B.
//
// Takes the live signal already fetched by the caller rather than fetching it
// itself — loadPage needs the same signal for D3's heartbeat caption, and
// fetching it twice would be a second query this spec's D6 forbids.
func resolveComponentStatus(c *domain.StatusComponent, sig domain.LiveSignal) string {
	if c.StatusMode == domain.StatusModeManual {
		return c.CurrentStatus
	}
	if sig.Status == "" {
		return domain.StatusOperational
	}
	if sig.Status == "unknown" {
		return c.CurrentStatus
	}
	return sig.Status
}

// heartbeatCaption is a cron component's uptime-figure replacement (D3): cron
// fails by silence, so no percentage is honest for it — "heartbeat · last
// seen 4 min ago" says what actually happened instead of a blank cell that
// reads as a bug.
func heartbeatCaption(sig domain.LiveSignal, now time.Time) string {
	if !sig.HasData || sig.LastSeen.IsZero() {
		return "heartbeat · never seen"
	}
	return "heartbeat · last seen " + minutesAgo(now.Sub(sig.LastSeen))
}

// minutesAgo renders elapsed time the way this page's other captions do —
// whole minutes, then hours — distinct from domain.HumanAgo's abbreviated
// "Nm ago" the operator-facing monitors list uses.
func minutesAgo(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	mins := int(d.Round(time.Minute).Minutes())
	if mins < 60 {
		return fmt.Sprintf("%d min ago", mins)
	}
	h := mins / 60
	m := mins % 60
	if m == 0 {
		return fmt.Sprintf("%dh ago", h)
	}
	return fmt.Sprintf("%dh%dm ago", h, m)
}

// formatDowntime renders Fails×interval as "52 min down" under an hour, else
// "Xh down" / "XhYm down" — the headline next to the percentage (D1): the
// unit a reader already owns, where the percentage is for comparing against
// a target.
func formatDowntime(d time.Duration) string {
	d = d.Round(time.Minute)
	mins := int(d.Minutes())
	if mins < 60 {
		return fmt.Sprintf("%d min down", mins)
	}
	h := mins / 60
	m := mins % 60
	if m == 0 {
		return fmt.Sprintf("%dh down", h)
	}
	return fmt.Sprintf("%dh%dm down", h, m)
}

// buildLatencySparkline renders a <polyline> points string for daily average
// latency across a 90-day window (D2) — the same normalize/back-fill/
// forward-fill algorithm monitors.go's buildSparkline uses for 24h latency,
// adapted to input that is already one aggregate per day (the same
// domain.UptimeWindow cells the uptime bar sums) rather than raw events
// binned by hour. Days with no successful probe are filled from the nearest
// earlier day with data (and the leading run from the first day that has
// one), so a monitor that only started mid-window doesn't draw a cliff to
// zero. Empty when no day has latency data at all.
func buildLatencySparkline(days []domain.UptimeWindow) string {
	const (
		width = 180
		yMin  = 2
		yMax  = 22
	)
	n := len(days)
	if n < 2 {
		return ""
	}
	avgs := make([]float64, n)
	have := make([]bool, n)
	haveAny := false
	var maxAvg float64
	for i, d := range days {
		if d.OKs == 0 {
			continue
		}
		v := float64(d.MeanMS())
		avgs[i] = v
		have[i] = true
		haveAny = true
		if v > maxAvg {
			maxAvg = v
		}
	}
	if !haveAny {
		return ""
	}
	firstVal := 0.0
	for i := 0; i < n; i++ {
		if have[i] {
			firstVal = avgs[i]
			break
		}
	}
	for i := 0; i < n; i++ {
		if have[i] {
			continue
		}
		if i == 0 {
			avgs[0] = firstVal
		} else {
			avgs[i] = avgs[i-1]
		}
	}
	var b strings.Builder
	xStep := float64(width) / float64(n-1)
	for i := 0; i < n; i++ {
		var y float64
		if maxAvg <= 0 {
			y = float64(yMax)
		} else {
			y = float64(yMin) + (avgs[i]/maxAvg)*float64(yMax-yMin)
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", float64(i)*xStep, y)
	}
	return b.String()
}

func statusSeverity(s string) int {
	switch s {
	case domain.StatusOperational:
		return 0
	case domain.StatusUnderMaintenance:
		return 1
	case domain.StatusDegraded:
		return 2
	case domain.StatusPartialOutage:
		return 3
	case domain.StatusMajorOutage:
		return 4
	}
	return 0
}

func statusLabel(s string) string {
	switch s {
	case domain.StatusOperational:
		return "Operational"
	case domain.StatusDegraded:
		return "Degraded performance"
	case domain.StatusPartialOutage:
		return "Partial outage"
	case domain.StatusMajorOutage:
		return "Major outage"
	case domain.StatusUnderMaintenance:
		return "Under maintenance"
	}
	return s
}

func bannerLabel(worst string) string {
	switch worst {
	case domain.StatusDegraded:
		return "Some systems are experiencing degraded performance"
	case domain.StatusPartialOutage:
		return "A partial outage is in progress"
	case domain.StatusMajorOutage:
		return "A major outage is in progress"
	case domain.StatusUnderMaintenance:
		return "Maintenance in progress"
	}
	return "All systems operational"
}

func statusCSS(s string) string {
	switch s {
	case domain.StatusOperational:
		return "bg-emerald-500"
	case domain.StatusDegraded:
		return "bg-amber-500"
	case domain.StatusPartialOutage:
		return "bg-orange-500"
	case domain.StatusMajorOutage:
		return "bg-rose-500"
	case domain.StatusUnderMaintenance:
		return "bg-sky-500"
	}
	return "bg-slate-500"
}

// sumWindow adds one day's rollup into a running window. Counts and buckets are
// additive; MaxMS is the max. Summing the same cells the bar renders is what
// keeps the headline figure and the bar from ever disagreeing.
func sumWindow(acc, day domain.UptimeWindow) domain.UptimeWindow {
	acc.OKs += day.OKs
	acc.Fails += day.Fails
	acc.Unmeasured += day.Unmeasured
	acc.Maintenance += day.Maintenance
	acc.SumMS += day.SumMS
	if day.MaxMS > acc.MaxMS {
		acc.MaxMS = day.MaxMS
	}
	for i := range acc.Buckets {
		acc.Buckets[i] += day.Buckets[i]
	}
	return acc
}

// fillUptime90 renders the component's 90-day figure for the template.
//
// Only actively-probed kinds get one. A cron monitor fails by going silent, and
// silence produces no 'fail' rows at all, so oks/(oks+fails) would read 100%
// for a job that has not run in a month — the one number worse than no number.
func (rc *resolvedComponent) fillUptime90(monitor *domain.PingMonitor) {
	if monitor == nil || !domain.IsActiveMonitorKind(monitor.Kind) || !rc.window90.HasData() {
		return
	}
	rc.ShowUptime90 = true
	rc.Uptime90 = fmt.Sprintf("%.2f%%", rc.window90.UptimePct())
	rc.Samples90 = groupThousands(rc.window90.Samples()) + " checks"
	rc.Excluded90 = excludedSummary(rc.window90)

	// D1: downtime is failed samples × how often the monitor is ACTUALLY
	// probed. Not a constant minute, and not the configured interval either:
	// the runner floors every monitor at its tick period, so a monitor asking
	// for 15s is probed every 60s and each of its samples stands for a
	// minute. probes.EffectiveInterval is that floor, shared with the
	// scheduler so the published number and the probe schedule cannot drift.
	rc.DowntimeCaption = formatDowntime(
		time.Duration(rc.window90.Fails) * probes.EffectiveInterval(monitor.ExpectedEvery))
	// D1: the exact mean, not a bucket percentile — p50/p95/max stay in the
	// day-cell tooltips below, where "≤" is honest.
	if rc.window90.OKs > 0 {
		rc.AvgLatency = fmt.Sprintf("avg %d ms", rc.window90.MeanMS())
	}

	if monitor.SLOTarget == nil {
		return
	}
	rc.SLOTarget = fmt.Sprintf("%.2f%%", *monitor.SLOTarget)
	// One probe per minute is the cadence the prober runs at, so a failed
	// sample stands for a minute of wall clock.
	left := rc.window90.BudgetLeft(*monitor.SLOTarget, time.Minute)
	switch {
	case left >= 0:
		rc.BudgetLeft = shortDur(left) + " of error budget left"
	default:
		rc.BudgetLeft = shortDur(-left) + " over budget"
	}
}

// groupThousands renders n with thin separators: 129600 reads as 129,600, which
// is the difference between a number a visitor can judge at a glance and a
// string of digits they have to count.
func groupThousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// excludedSummary says, in words, what the percentage left out. One probe per
// minute, so a sample is a minute of wall clock.
//
// Empty when nothing was excluded — the common case, and a page that says
// "0 min excluded" everywhere trains people to stop reading it.
func excludedSummary(w domain.UptimeWindow) string {
	var parts []string
	if w.Maintenance > 0 {
		parts = append(parts, fmt.Sprintf("%s min maintenance", groupThousands(w.Maintenance)))
	}
	if w.Unmeasured > 0 {
		// Named for what it is from the reader's side: we could not measure,
		// so we do not claim either way.
		parts = append(parts, fmt.Sprintf("%s min not measured", groupThousands(w.Unmeasured)))
	}
	if len(parts) == 0 {
		return ""
	}
	// Prefixed, not suffixed: "4 min not measured excluded" is a sentence
	// nobody can parse on first read.
	return "excluded: " + strings.Join(parts, " · ")
}

// dayTooltip is one history cell's hover text: the date, then that day's
// availability and p95 when the day has samples at all.
func dayTooltip(cell domain.HistoryCell) string {
	date := cell.Bucket.Format("2006-01-02")
	if !cell.Window.HasData() {
		if cell.Status == "fail" {
			return date + " · no ping received"
		}
		return date + " · no data"
	}
	return fmt.Sprintf("%s · %.2f%% · %d ok / %d fail · p95 ≤%dms",
		date, cell.Window.UptimePct(), cell.OKs, cell.Fails, cell.Window.Percentile(0.95))
}

// shortDur renders a budget as minutes up to an hour, then hours and minutes.
func shortDur(d time.Duration) string {
	d = d.Round(time.Minute)
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	h := int(d.Hours())
	m := int(d.Minutes()) - h*60
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%02dm", h, m)
}
