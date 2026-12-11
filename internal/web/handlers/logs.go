// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/firehose"
	"github.com/zone33hq/kissops/internal/metrics"
	"github.com/zone33hq/kissops/internal/plan"
)

// LogsHandler serves the /logs HTMX page and its partial endpoints.
type LogsHandler struct {
	meta   domain.MetaStore
	events domain.LogStore
	fh     *firehose.Buffers
	metr   *metrics.Registry
	tmpl   map[string]*template.Template
	// arch is nil when cold search is unavailable; every archive surface
	// checks for nil and refuses instead of rendering.
	arch *LogsArchiveDeps
}

func NewLogsHandler(meta domain.MetaStore, events domain.LogStore, fh *firehose.Buffers, reg *metrics.Registry, tmpl map[string]*template.Template) *LogsHandler {
	return &LogsHandler{meta: meta, events: events, fh: fh, metr: reg, tmpl: tmpl}
}

// LogsArchiveDeps is what cold search needs. A nil pointer on the handler
// means the archive is unavailable and no archive UI renders.
type LogsArchiveDeps struct {
	Manifest domain.ArchiveManifest
	Resolver *archive.Resolver
	Policies interface {
		GetRetentionPolicy(ctx context.Context, orgID domain.OrgID) (*domain.RetentionPolicy, error)
	}
	// Orgs is the plan gate's source: every archive surface loads the org and
	// checks plan.CanArchive before it touches a manifest or a bucket.
	Orgs interface {
		GetOrg(ctx context.Context, id domain.OrgID) (*domain.Org, error)
	}
	// Health feeds the stalled banner on /logs. nil renders no banner.
	Health     domain.ArchiveHealthSource
	OpenBucket func(domain.ArchiveDest) (domain.ObjectStore, error)
	Budget     archive.Budget
}

// WithArchive enables cold search on the handler.
func (h *LogsHandler) WithArchive(d *LogsArchiveDeps) *LogsHandler {
	h.arch = d
	return h
}

type firehoseRow struct {
	Timestamp time.Time
	Category  string
	Outcome   string
	Level     string
	Source    string
	Snippet   string
	Pretty    template.HTML // pretty-printed JSON, if `raw` parses
	Reason    string
}

type sparkSeries struct {
	Category  string
	Outcome   string
	Stroke    string
	SVG       template.HTML
	PerMinute uint32 // events in the last 60s (sum of trailing 12 × 5s buckets)
	Dropped   uint32 // dropped events in the last 60s for this category; template shows this only when non-zero
}

// Page serves GET /logs — the full page.
func (h *LogsHandler) Page(w http.ResponseWriter, r *http.Request) {
	uid, ok := auth.UserFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	email, _ := auth.UserEmailFromContext(r.Context())
	projects, _ := h.meta.ListProjects(r.Context(), orgID)

	// The chrome middleware already validated ?project= and defaults a
	// project-scoped member into their project. No project means "show the
	// picker", never "pick the first one".
	projectID := string(CurrentProjectIDFromContext(r.Context()))
	var projectName string
	for _, p := range projects {
		if string(p.ID) == projectID {
			projectName = p.Name
			break
		}
	}
	q := r.URL.Query().Get("q")
	level := r.URL.Query().Get("level")
	category := r.URL.Query().Get("category")
	since := sinceParam(r)

	token := h.firstActiveToken(r, orgID, domain.ProjectID(projectID))
	host := hostFromRequest(r)

	now := time.Now()
	from := r.URL.Query().Get("from")
	to := r.URL.Query().Get("to")
	tz := r.URL.Query().Get("tz")
	// The 7d and 30d presets are custom windows the server fills in UTC, so
	// one click reaches the archive without the user typing dates.
	if days, ok := presetDays[since]; ok && from == "" {
		from = now.UTC().Add(-time.Duration(days) * 24 * time.Hour).Format(customInputLayout)
		to = now.UTC().Format(customInputLayout)
		tz = "Z"
	}
	customSince, customUntil, custom := parseCustomWindow(from, to, tz)
	if custom && !isPreset(since) {
		since = "custom"
	}

	var rows []firehoseRow
	var latestSeq uint64
	if custom {
		// Custom window: a bounded database search, not the live firehose.
		logRows, err := h.events.SearchLogs(r.Context(), domain.LogQuery{
			OrgID: orgID, ProjectID: domain.ProjectID(projectID),
			Search: q, Level: level, Category: category,
			Since: customSince, Until: customUntil, Limit: 200,
		})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		// SearchLogs already returns newest first, which is the order the
		// list renders in, so keep it. A custom window is a storage search:
		// the template disables polling for it, so there is no cursor.
		events := make([]firehose.Event, 0, len(logRows))
		for i := range logRows {
			events = append(events, firehose.Event{
				Timestamp: logRows[i].Timestamp,
				Category:  logRows[i].Category,
				Outcome:   "routed",
				Level:     logRows[i].Level,
				Source:    logRows[i].Source,
				Raw:       logRows[i].Raw,
			})
		}
		rows = toFirehoseRows(events, "", "", "")
	} else {
		// Initial firehose snapshot from the in-memory buffer. The buffer only
		// holds an hour of live traffic, so a wider preset (24h) is capped here;
		// 7d/30d/custom windows never reach this branch (they search storage).
		// The cursor comes back from the same locked read as the snapshot, so
		// the first poll resumes exactly where this render stopped.
		events, cursor := h.fh.Since(projectID, now.Add(-bufferWindow(since)))
		rows = toFirehoseRows(newestFirst(events), q, level, category)
		latestSeq = cursor
	}

	sparks := h.renderSparks(projectID)

	var archiveApp bool
	var archivedThru, archiveBannerText, sourceLine string
	if h.arch != nil && h.archiveAllowed(r.Context(), orgID) {
		// The lock chip is a claim about the archive, not about the window
		// being searched: it renders whenever audit is the selected channel,
		// custom window or not.
		if category == "audit" {
			if last, lerr := h.arch.Manifest.LastArchiveObject(r.Context(), orgID, domain.ProjectID(projectID), "audit"); lerr == nil && last != nil {
				archivedThru = last.End().Format("2006-01-02 15:04")
			}
		}
		// Cold search applies only to a resolved custom window: it needs a
		// bounded [since, until), which a relative preset does not give.
		if custom {
			if dest, derr := h.arch.Resolver.Resolve(r.Context(), orgID, domain.ProjectID(projectID)); derr == nil && dest != nil {
				pol, perr := h.arch.Policies.GetRetentionPolicy(r.Context(), orgID)
				if perr != nil || pol == nil {
					def := domain.DefaultSelfHosted(orgID, now)
					pol = &def
				}
				days := map[string]int{"audit": pol.AuditLogDays, "access": pol.AccessLogDays, "app": pol.AppLogDays}
				archiveApp = archiveApplies(category, customSince, days, now)
				sourceLine = archiveSourceLine(category, days, archiveApp, now)
			}
		}
		// A stalled archive has to be impossible to miss, and /logs is where
		// people are when it matters. rows and herr are passed straight
		// through: a health error must still produce a banner, not a silent
		// empty one.
		if h.arch.Health != nil {
			rows, herr := h.arch.Health.ListArchiveHealth(r.Context(), orgID)
			archiveBannerText = archiveBanner(rows, herr, now)
		}
	}

	data := map[string]any{
		"User":           uid,
		"UserEmail":      email,
		"OrgID":          orgID,
		"Projects":       projects,
		"ProjectID":      projectID,
		"ProjectName":    projectName,
		"Token":          token,
		"Host":           host,
		"Q":              q,
		"Level":          level,
		"Category":       category,
		"Since":          since,
		"SinceLabel":     sinceLabel(since),
		"LatestSeq":      latestSeq,
		"Rows":           rows,
		"Sparks":         sparks,
		"Custom":         custom,
		"From":           from,
		"To":             to,
		"Tz":             tz,
		"ArchiveApplies": archiveApp,
		"ArchivedThru":   archivedThru,
		"SourceLine":     sourceLine,
		"ArchiveBanner":  archiveBannerText,
	}
	tmpl, ok2 := h.tmpl["logs_list"]
	if !ok2 {
		http.Error(w, "template not found: logs_list", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

// Tail returns the rows partial for HTMX polling.
func (h *LogsHandler) Tail(w http.ResponseWriter, r *http.Request) {
	if _, ok := auth.UserFromContext(r.Context()); !ok {
		http.Error(w, "unauth", http.StatusUnauthorized)
		return
	}
	project := r.URL.Query().Get("project")
	cursor, cursorErr := strconv.ParseUint(r.URL.Query().Get("since_seq"), 10, 64)
	events, next := h.fh.SinceSeq(project, cursor)
	switch {
	case cursorErr != nil:
		// No usable cursor (first poll after a partial render, or a hand-made
		// request). Do not replay the ring from zero, and do not answer 204
		// either: without the out-of-band cursor below the tail would never
		// learn its position and would stay stuck forever. Sync silently.
		events = nil
	case len(events) == 0:
		// Nothing new. 204 means HTMX performs no swap at all, which is what
		// stops empty polls from stacking copies of the empty state into the
		// list. The cursor cannot have moved, so it needs no update.
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Filters can hide every new event. That still counts as progress: the
	// cursor advances so the same events are not fetched again on every poll.
	rows := toFirehoseRows(newestFirst(events),
		r.URL.Query().Get("q"),
		r.URL.Query().Get("level"),
		r.URL.Query().Get("category"))

	data := map[string]any{
		"ProjectID": project,
		"Rows":      rows,
		"LatestSeq": next,
	}
	tmpl, ok := h.tmpl["logs_list"]
	if !ok {
		http.Error(w, "template not found", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = tmpl.ExecuteTemplate(w, "_logs_tail", data)
}

// Sparks returns the sparkline strip partial.
func (h *LogsHandler) Sparks(w http.ResponseWriter, r *http.Request) {
	if _, ok := auth.UserFromContext(r.Context()); !ok {
		http.Error(w, "unauth", http.StatusUnauthorized)
		return
	}
	project := r.URL.Query().Get("project")
	data := map[string]any{
		"Sparks": h.renderSparks(project),
	}
	tmpl, ok := h.tmpl["logs_list"]
	if !ok {
		http.Error(w, "template not found", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = tmpl.ExecuteTemplate(w, "_logs_sparks", data)
}

// History is the persisted-log fallback (used by the "Search" form rather
// than the firehose, e.g., when the user pastes a phrase that may have hit
// the DB hours ago).
func (h *LogsHandler) History(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	q := domain.LogQuery{
		OrgID:     orgID,
		ProjectID: domain.ProjectID(r.URL.Query().Get("project")),
		Search:    r.URL.Query().Get("q"),
		Level:     r.URL.Query().Get("level"),
		Category:  r.URL.Query().Get("category"),
		Limit:     200,
	}
	if dur, err := parseSinceWindow(sinceParam(r)); err == nil {
		q.Since = time.Now().UTC().Add(-dur)
	}
	logRows, err := h.events.SearchLogs(r.Context(), q)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// SearchLogs returns newest first, the order the list renders in.
	events := make([]firehose.Event, 0, len(logRows))
	for i := range logRows {
		events = append(events, firehose.Event{
			Timestamp: logRows[i].Timestamp,
			Category:  logRows[i].Category,
			Outcome:   "routed",
			Level:     logRows[i].Level,
			Source:    logRows[i].Source,
			Raw:       logRows[i].Raw,
		})
	}
	since := sinceParam(r)
	data := map[string]any{
		"ProjectID":  r.URL.Query().Get("project"),
		"Rows":       toFirehoseRows(events, "", "", ""),
		"Since":      since,
		"SinceLabel": sinceLabel(since),
	}
	tmpl, ok2 := h.tmpl["logs_list"]
	if !ok2 {
		http.Error(w, "template not found", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = tmpl.ExecuteTemplate(w, "_logs_rows", data)
}

func (h *LogsHandler) renderSparks(project string) []sparkSeries {
	if project == "" {
		return nil
	}
	snaps := h.metr.ProjectSnapshots(project, []string{"app", "access", "audit"})
	dropped := make(map[string]uint32, len(snaps))
	for _, s := range snaps {
		if s.Outcome == "dropped" {
			dropped[s.Category] = lastMinuteSum(s.Values)
		}
	}
	out := make([]sparkSeries, 0, len(snaps))
	for _, s := range snaps {
		if s.Outcome != "received" {
			continue
		}
		stroke := strokeFor(s.Category, s.Outcome)
		out = append(out, sparkSeries{
			Category:  s.Category,
			Outcome:   s.Outcome,
			Stroke:    stroke,
			SVG:       metrics.SparklineSVG(s.Values, 120, 24, stroke),
			PerMinute: lastMinuteSum(s.Values),
			Dropped:   dropped[s.Category],
		})
	}
	return out
}

// lastMinuteSum totals the trailing 60 seconds of a Counter snapshot.
// Buckets are 5s wide and ordered oldest → newest, so we sum the last 12.
func lastMinuteSum(buckets [60]uint32) uint32 {
	var n uint32
	for i := len(buckets) - 12; i < len(buckets); i++ {
		n += buckets[i]
	}
	return n
}

// newestFirst reverses a buffer slice, which arrives oldest first, into the
// order the log list renders in. The tail prepends each batch with
// hx-swap="afterbegin", so a batch must be newest first for the newest row
// to land at the top and the list to keep one consistent order.
func newestFirst(events []firehose.Event) []firehose.Event {
	out := make([]firehose.Event, 0, len(events))
	for i := len(events) - 1; i >= 0; i-- {
		out = append(out, events[i])
	}
	return out
}

func toFirehoseRows(events []firehose.Event, q, level, category string) []firehoseRow {
	out := make([]firehoseRow, 0, len(events))
	ql := strings.ToLower(q)
	for _, e := range events {
		if level != "" && e.Level != level {
			continue
		}
		if category != "" && e.Category != category {
			continue
		}
		if ql != "" && !strings.Contains(strings.ToLower(string(e.Raw)), ql) {
			continue
		}
		row := firehoseRow{
			Timestamp: e.Timestamp,
			Category:  e.Category,
			Outcome:   e.Outcome,
			Level:     e.Level,
			Source:    e.Source,
			Reason:    e.Reason,
			Snippet:   logSnippet(string(e.Raw)),
		}
		if maybeJSON(e.Raw) {
			var pretty any
			if err := json.Unmarshal(e.Raw, &pretty); err == nil {
				if b, err := json.MarshalIndent(pretty, "", "  "); err == nil {
					//nolint:gosec // G203: the payload is passed through HTMLEscapeString
					row.Pretty = template.HTML("<pre class=\"text-xs whitespace-pre-wrap\">" + template.HTMLEscapeString(string(b)) + "</pre>")
				}
			}
		}
		out = append(out, row)
	}
	return out
}

func maybeJSON(b []byte) bool {
	for _, c := range b {
		if c == ' ' || c == '\t' || c == '\n' {
			continue
		}
		return c == '{' || c == '['
	}
	return false
}

func logSnippet(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

func strokeFor(category, outcome string) string {
	switch outcome {
	case "received":
		return "#94a3b8" // slate-400
	case "dropped":
		return "#f43f5e" // rose-500
	}
	// routed: colour by category
	switch category {
	case "access":
		return "#10b981" // emerald-500
	case "audit":
		return "#a855f7" // purple-500
	default:
		return "#6366f1" // indigo-500
	}
}

func parseSinceWindow(s string) (time.Duration, error) {
	switch strings.ToLower(s) {
	case "5m":
		return 5 * time.Minute, nil
	case "15m":
		return 15 * time.Minute, nil
	case "1h":
		return time.Hour, nil
	case "24h":
		return 24 * time.Hour, nil
	default:
		return time.ParseDuration(s)
	}
}

func defaultSince(s string) string {
	if s == "" {
		return "1h"
	}
	return s
}

// sinceParam reads the "since" query param off a request and applies the
// default range. All three handlers that display the range (Page, Tail,
// History) must call this rather than reaching into r.URL.Query() directly,
// so the value can't drift between them.
func sinceParam(r *http.Request) string {
	return defaultSince(r.URL.Query().Get("since"))
}

// bufferWindow caps a selected range to an hour — the most the in-memory
// firehose buffer ever holds. Callers reading that buffer (Page's initial
// snapshot) use this instead of the raw selected duration.
func bufferWindow(since string) time.Duration {
	dur, err := parseSinceWindow(since)
	if err != nil || dur > time.Hour {
		return time.Hour
	}
	return dur
}

// sinceLabel is what the empty state should say it searched: the selected
// label itself when it fits inside the live buffer's one-hour horizon,
// otherwise "hour of live stream" since that's still all the buffer covers
// (History reads from storage for anything wider). Page, Tail, and History
// all call this rather than reaching for "Since" directly, so the copy can't
// drift between them.
func sinceLabel(since string) string {
	switch {
	case since == "custom":
		return "selected window"
	case isPreset(since):
		// 7d and 30d are database (plus archive) searches, so the label is exact.
		return since
	}
	dur, err := parseSinceWindow(since)
	if err != nil {
		dur = time.Hour
	}
	if dur <= time.Hour {
		return since
	}
	return "hour of live stream"
}

// presetDays maps the two long presets to a window length. They exist so
// the archive is one click away: 24h is the live buffer, 7d and 30d are
// database plus bucket.
var presetDays = map[string]int{"7d": 7, "30d": 30}

// customInputLayout is what a datetime-local input holds.
const customInputLayout = "2006-01-02T15:04"

func isPreset(since string) bool {
	_, ok := presetDays[since]
	return ok
}

// archiveSourceLine says where a custom range is served from, so the
// presence or absence of the Archive block below is never a mystery.
func archiveSourceLine(category string, retentionDays map[string]int, archiveApp bool, now time.Time) string {
	if archiveApp {
		return "Reading the hot database and the archive bucket for this range."
	}
	days := retentionDays[category]
	label := category
	if category == "" {
		label = "the shortest category"
		days = 0
		for _, d := range retentionDays {
			if days == 0 || d < days {
				days = d
			}
		}
	}
	if days <= 0 {
		return ""
	}
	boundary := now.UTC().Add(-time.Duration(days) * 24 * time.Hour)
	return fmt.Sprintf("This range is inside hot retention (%s: %d days, back to %s UTC), so it is served from the database only. The archive bucket holds a copy and answers ranges that start earlier.",
		label, days, boundary.Format("2006-01-02"))
}

// maxArchiveWindow caps the archive scan of one request; a longer range is
// clamped to its most recent seven days and the block header says so.
const maxArchiveWindow = 7 * 24 * time.Hour

// parseCustomWindow reads the from/to inputs (browser-local, minute
// precision) plus the browser's UTC offset, and returns UTC bounds.
func parseCustomWindow(from, to, offset string) (since, until time.Time, ok bool) {
	if from == "" || to == "" {
		return since, until, false
	}
	if offset == "" {
		offset = "Z"
	}
	layout := "2006-01-02T15:04Z07:00"
	if offset == "Z" {
		layout = "2006-01-02T15:04Z"
	}
	var err error
	if since, err = time.Parse(layout, from+offset); err != nil {
		return since, until, false
	}
	if until, err = time.Parse(layout, to+offset); err != nil {
		return since, until, false
	}
	since, until = since.UTC(), until.UTC()
	if !until.After(since) {
		return since, until, false
	}
	return since, until, true
}

// clampArchiveWindow keeps the most recent maxArchiveWindow of a range for
// the bucket scan: results come newest first, so "the last 30 days" means
// the seven most recent, and the header says so. The hot search keeps the
// whole range; only the scan is bounded.
func clampArchiveWindow(since, until time.Time) (time.Time, bool) {
	if until.Sub(since) > maxArchiveWindow {
		return until.Add(-maxArchiveWindow), true
	}
	return since, false
}

// archiveApplies decides whether the archive partial renders: only when the
// window starts before the category's hot retention. For "all", the
// shortest retention among archived categories decides.
func archiveApplies(category string, since time.Time, retentionDays map[string]int, now time.Time) bool {
	days := retentionDays[category]
	if category == "" {
		days = 0
		for _, d := range retentionDays {
			if days == 0 || d < days {
				days = d
			}
		}
	}
	if days <= 0 {
		return false
	}
	return since.Before(now.Add(-time.Duration(days) * 24 * time.Hour))
}

func hostFromRequest(r *http.Request) string {
	if r.Host != "" {
		return fmt.Sprintf("http://%s", r.Host)
	}
	return "http://localhost:8080"
}

type contextPageData struct {
	Source string
	Around time.Time
	Rows   []firehoseRow
}

// Context returns 20 rows before + 20 rows after a given timestamp for a
// given source, rendered as the _logs_context partial.
func (h *LogsHandler) Context(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	project := r.URL.Query().Get("project")
	source := r.URL.Query().Get("source")
	around, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("ts"))
	if err != nil {
		http.Error(w, "bad ts", 400)
		return
	}
	logRows, err := h.events.ContextLogs(r.Context(), domain.ContextQuery{
		OrgID:     orgID,
		ProjectID: domain.ProjectID(project),
		Source:    source,
		Around:    around,
		Before:    20,
		After:     20,
	})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	events := make([]firehose.Event, 0, len(logRows))
	for _, lr := range logRows {
		events = append(events, firehose.Event{
			Timestamp: lr.Timestamp,
			Category:  lr.Category,
			Outcome:   "routed",
			Level:     lr.Level,
			Source:    lr.Source,
			Raw:       lr.Raw,
		})
	}
	data := contextPageData{
		Source: source,
		Around: around,
		Rows:   toFirehoseRows(events, "", "", ""),
	}
	tmpl, ok := h.tmpl["logs_list"]
	if !ok {
		http.Error(w, "template not found: logs_list", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = tmpl.ExecuteTemplate(w, "_logs_context", data)
}

// archiveBanner is the red banner on /logs. It shows when the archive is
// stalled (domain.ArchiveHealth.Stalled — the same rule the alert uses), when
// hours were pruned before reaching the bucket, or when the state could not
// be computed at all. /logs is where people are when it matters, so a health
// error is shown rather than dropped: it never means "nothing to show", and
// it never silently clears whatever the rows themselves say.
func archiveBanner(rows []domain.ArchiveHealth, err error, now time.Time) string {
	var parts []string
	if err != nil {
		parts = append(parts, "Archive status unknown: "+err.Error())
	}
	for _, r := range rows {
		if r.Stalled(now) {
			parts = append(parts, "Log archive stalled"+stalledSince(r)+": "+r.StallCause())
		}
		if r.LostHours > 0 {
			parts = append(parts, lostHoursText(r.LostHours))
		}
	}
	return strings.Join(parts, " · ")
}

// stalledSince is " since <time>" for a stalled archive: the oldest
// unarchived hour when known, else the last success; "" when neither is.
// Shared by the /logs banner (archiveBanner) and the settings strip
// (archiveStatusLine) so the wording cannot drift between the two.
func stalledSince(h domain.ArchiveHealth) string {
	since := h.BehindSince
	if since == nil {
		since = h.LastSuccessAt
	}
	if since == nil {
		return ""
	}
	return " since " + since.UTC().Format("2006-01-02 15:04 UTC")
}

// lostHoursText is the "pruned before archived" message shared by the /logs
// banner and the settings strip, so the two can't drift.
func lostHoursText(n int) string {
	return fmt.Sprintf("Up to %d log hours were pruned before they were archived", n)
}

// archiveAllowed is the silent form of archiveEntitled, for the page: an org
// whose plan has no archive simply sees none of the archive UI.
func (h *LogsHandler) archiveAllowed(ctx context.Context, orgID domain.OrgID) bool {
	org, err := h.meta.GetOrg(ctx, orgID)
	return err == nil && plan.CanArchive(org)
}

// archiveEntitled loads the org and refuses a plan that does not include the
// archive. Every archive surface calls it before the first manifest query or
// bucket call: the settings page declining to render is not enforcement.
func (h *LogsHandler) archiveEntitled(w http.ResponseWriter, r *http.Request, orgID domain.OrgID) bool {
	org, err := h.meta.GetOrg(r.Context(), orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	if !plan.CanArchive(org) {
		plan.WriteUpgradeRequired(w, r, "the log archive")
		return false
	}
	return true
}

// Archive is the HTMX partial under the hot results.
func (h *LogsHandler) Archive(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok || h.arch == nil {
		http.Error(w, "archive unavailable", http.StatusNotFound)
		return
	}
	if !h.archiveEntitled(w, r, orgID) {
		return
	}
	pid := domain.ProjectID(r.URL.Query().Get("project"))
	since, until, okw := parseCustomWindow(r.URL.Query().Get("from"), r.URL.Query().Get("to"), r.URL.Query().Get("tz"))
	if !okw {
		http.Error(w, "from and to are required", http.StatusBadRequest)
		return
	}
	since, clamped := clampArchiveWindow(since, until)
	dest, err := h.arch.Resolver.Resolve(r.Context(), orgID, pid)
	if err != nil || dest == nil {
		http.Error(w, "no archive destination", http.StatusNotFound)
		return
	}
	q := domain.ArchiveQuery{OrgID: orgID, ProjectID: pid, Category: r.URL.Query().Get("category"), Since: since, Until: until}
	f := domain.RowFilter{Level: r.URL.Query().Get("level"), Search: r.URL.Query().Get("q"), Since: since, Until: until}
	rows, stats, err := archive.Search(r.Context(), h.arch.Manifest, h.arch.OpenBucket, *dest, q, f, h.arch.Budget)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	events := make([]firehose.Event, 0, len(rows))
	for _, e := range rows {
		events = append(events, firehose.Event{Timestamp: e.Timestamp, Category: e.Category, Outcome: "archive", Level: e.Level, Source: e.Source, Raw: e.Raw})
	}
	data := map[string]any{
		"ProjectID": string(pid), "Category": q.Category, "Since": since, "Until": until,
		"Stats": stats, "Rows": toFirehoseRows(events, "", "", ""), "Q": f.Search, "Level": f.Level,
		"Tz": r.URL.Query().Get("tz"), "From": r.URL.Query().Get("from"), "To": r.URL.Query().Get("to"),
		"Clamped": clamped,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl["logs_list"].ExecuteTemplate(w, "_logs_archive", data)
}

// ArchiveObject streams the original object for one hour through the auth
// check. Content-Disposition names the file after the hour.
func (h *LogsHandler) ArchiveObject(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok || h.arch == nil {
		http.NotFound(w, r)
		return
	}
	if !h.archiveEntitled(w, r, orgID) {
		return
	}
	obj, dest, err := h.archiveObject(r, orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	store, err := h.arch.OpenBucket(*dest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	rc, size, err := store.Get(r.Context(), obj.ObjectKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s-%02d.jsonl.gz"`, obj.Category, obj.DayString(), obj.Hour))
	if size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	_, _ = io.Copy(w, rc)
}

// ArchiveVerify re-hashes one hour against the manifest and the chain.
func (h *LogsHandler) ArchiveVerify(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok || h.arch == nil {
		http.NotFound(w, r)
		return
	}
	if !h.archiveEntitled(w, r, orgID) {
		return
	}
	obj, dest, err := h.archiveObject(r, orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	store, err := h.arch.OpenBucket(*dest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	res := archive.VerifyObject(r.Context(), store, *obj)
	// No Since: ListArchiveObjects orders newest first, so the single row at
	// Limit 1 is the immediate predecessor whatever the gap — a hardcoded
	// lookback window would miss an older one and fail open.
	prev, perr := h.arch.Manifest.ListArchiveObjects(r.Context(), domain.ArchiveQuery{
		OrgID: orgID, ProjectID: obj.ProjectID, Category: obj.Category, Until: obj.Start(), Limit: 1,
	})
	chainOK, chainChecked := chainLinkOK(*obj, prev, perr)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl["logs_list"].ExecuteTemplate(w, "_logs_archive_verify",
		map[string]any{"Res": res, "ChainOK": chainOK, "ChainChecked": chainChecked, "Obj": obj})
}

// chainLinkOK is the pure decision behind the chain-link check: does the
// manifest row immediately before obj (by Start, or none) match what obj
// claims as its predecessor. checked is false only when the lookup itself
// failed — the caller must not report "does not match" for an unknown state.
func chainLinkOK(obj domain.ArchiveObject, prev []domain.ArchiveObject, err error) (ok, checked bool) {
	if err != nil {
		return false, false
	}
	if obj.PrevSHA256 == "" {
		// First object of its chain: a break only if a predecessor exists.
		return len(prev) == 0, true
	}
	return len(prev) == 1 && prev[0].SHA256 == obj.PrevSHA256, true
}

// ArchiveContext is the drawer for an archived row: n lines either side
// from the same object.
func (h *LogsHandler) ArchiveContext(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok || h.arch == nil {
		http.NotFound(w, r)
		return
	}
	if !h.archiveEntitled(w, r, orgID) {
		return
	}
	obj, dest, err := h.archiveObject(r, orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	at, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("ts"))
	if err != nil {
		http.Error(w, "bad ts", http.StatusBadRequest)
		return
	}
	store, err := h.arch.OpenBucket(*dest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	rows, err := archive.ContextFromObject(r.Context(), store, *obj, at, 20)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	events := make([]firehose.Event, 0, len(rows))
	for _, e := range rows {
		events = append(events, firehose.Event{Timestamp: e.Timestamp, Category: obj.Category, Outcome: "archive", Level: e.Level, Source: e.Source, Raw: e.Raw})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl["logs_list"].ExecuteTemplate(w, "_logs_context", map[string]any{"Rows": toFirehoseRows(events, "", "", ""), "Around": at, "Source": obj.Category})
}

// archiveObject resolves ?project&category&day&hour to a manifest row and
// its destination, scoped to the caller's org.
func (h *LogsHandler) archiveObject(r *http.Request, orgID domain.OrgID) (*domain.ArchiveObject, *domain.ArchiveDest, error) {
	pid := domain.ProjectID(r.URL.Query().Get("project"))
	day, err := time.Parse("2006-01-02", r.URL.Query().Get("day"))
	if err != nil {
		return nil, nil, errors.New("bad day")
	}
	hour, err := strconv.Atoi(r.URL.Query().Get("hour"))
	if err != nil || hour < 0 || hour > 23 {
		return nil, nil, errors.New("bad hour")
	}
	p := domain.HourPartition{OrgID: orgID, ProjectID: pid, Category: r.URL.Query().Get("category"), Day: day, Hour: hour}
	objs, err := h.arch.Manifest.ListArchiveObjects(r.Context(), domain.ArchiveQuery{OrgID: orgID, ProjectID: pid, Category: p.Category, Since: p.Start(), Until: p.End(), Limit: 1})
	if err != nil || len(objs) == 0 {
		return nil, nil, errors.New("no archived object for that hour")
	}
	dest, err := h.arch.Resolver.Resolve(r.Context(), orgID, pid)
	if err != nil || dest == nil {
		return nil, nil, errors.New("no archive destination")
	}
	return &objs[0], dest, nil
}

func (h *LogsHandler) firstActiveToken(r *http.Request, orgID domain.OrgID, projectID domain.ProjectID) string {
	if projectID == "" {
		return ""
	}
	tokens, err := h.meta.ListIngestTokens(r.Context(), orgID, projectID)
	if err != nil {
		return ""
	}
	if tok := domain.ActiveServerToken(tokens); tok != nil {
		return tok.Token
	}
	return ""
}
