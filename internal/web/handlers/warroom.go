// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// WarroomMetaStore is the narrow MetaStore subset Warroom needs. Declared
// locally so tests can stub it without depending on the whole MetaStore.
type WarroomMetaStore interface {
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	ListPingMonitorsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.PingMonitor, error)
	ListAlerts(ctx context.Context, orgID domain.OrgID, statusFilter string, sinceDays, limit int) ([]domain.Alert, error)
	// ListAlertsForProject powers the per-project Alerts warroom tile —
	// open-status alerts scoped to one project, used to compute "X open,
	// Y unassigned" without scanning the whole org's alert table.
	ListAlertsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, statusFilter string, sinceDays, limit int) ([]domain.Alert, error)
	ListNotificationChannels(ctx context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error)
	ListRoutingKeys(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.RoutingKey, error)
	ListIngestTokens(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.IngestToken, error)
	GetDefaultEscalationPolicy(ctx context.Context, orgID domain.OrgID) (*domain.EscalationPolicy, error)
	ListHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.Host, error)
	ListProjectHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (domain.ProjectHostView, error)
	ListLinkedHostsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.Host, error)
	SnoozeProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID, until time.Time) error
	// Rotation widget on the warroom shows the current on-call per org-rotation.
	ListRotations(ctx context.Context, orgID domain.OrgID) ([]domain.Rotation, error)
	ResolveOnCall(ctx context.Context, orgID domain.OrgID, rotationID domain.RotationID, offset int, at time.Time) (*domain.UserID, error)
	ListActiveOverrides(ctx context.Context, orgID domain.OrgID, rotationID domain.RotationID, at time.Time) ([]domain.RotationOverride, error)
	GetUserByID(ctx context.Context, userID domain.UserID) (*domain.User, error)
}

// WarroomEventStore is the narrow EventStore subset Warroom needs.
type WarroomEventStore interface {
	ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error)
	CountErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error)
	LastEventBeforePerGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, cutoff time.Time) (map[string]time.Time, error)
	SearchLogs(ctx context.Context, q domain.LogQuery) ([]domain.LogEvent, error)
	CountLogsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error)
	LastPing(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID) (*domain.PingEvent, error)
	ListLatestVitals(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.HostVitalsLatest, error)
	ListLatestVitalsForAgents(ctx context.Context, orgID domain.OrgID, agentIDs []string) ([]domain.HostVitalsLatest, error)
	LatestHardwarePerHost(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (map[string]*domain.HardwareCheck, error)
	ListProjectReleases(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since time.Time, limit int) ([]domain.ProjectRelease, error)
}

type WarroomHandler struct {
	meta    WarroomMetaStore
	events  WarroomEventStore
	backups domain.BackupStore // optional; nil disables the backup tile
	status  warroomStatusPages // optional; nil hides the status page link
	tmpl    map[string]*template.Template
}

// warroomStatusPages is the one status-page read the War Room needs.
type warroomStatusPages interface {
	GetStatusPageByProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (*domain.StatusPage, error)
}

// WithStatusPages shows a link to the project's public status page, when it
// is served publicly.
func (h *WarroomHandler) WithStatusPages(s warroomStatusPages) *WarroomHandler {
	h.status = s
	return h
}

func NewWarroomHandler(meta WarroomMetaStore, events WarroomEventStore, tmpl map[string]*template.Template) *WarroomHandler {
	return &WarroomHandler{meta: meta, events: events, tmpl: tmpl}
}

// WithBackups attaches a BackupStore so the Backups warroom tile renders.
func (h *WarroomHandler) WithBackups(b domain.BackupStore) *WarroomHandler {
	h.backups = b
	return h
}

// Card is the shape every Warroom card renders with. PrimaryStat is HTML-safe
// plain text; the template applies styling.
type Card struct {
	Icon       string
	Title      string
	BadgeLabel string // "OK" | "WARN" | "CRIT" | "SETUP"
	BadgeKind  string // "ok" | "warn" | "crit" | "setup"
	Primary    string // headline number/state, e.g. "UP · 99.99 %"
	Secondary  string // one-line context, e.g. "SSL valid · 42 d"
	CTALabel   string
	CTAURL     string
	Mock       bool   // shows a "mock data" footer
	SetupHint  string // shown when BadgeKind == "setup"
}

// TimelineEntry is one row of the unified feed.
type TimelineEntry struct {
	At   time.Time
	Kind string // "error" | "alert" | "uptime" | "deploy" | "log"
	// Active is set on Kind=="uptime" rows derived from a late monitor: true
	// when that monitor's own kind is actively probed (domain.IsActiveMonitorKind),
	// false for a late cron heartbeat. Drives the sky-blue styling in
	// project_warroom.html instead of a second string literal to match.
	Active  bool
	Message string
}

// Snooze handles POST /projects/{id}/snooze. Form field "duration" is one of
// 30m, 1h, 2h. Sets projects.snoozed_until and bounces back to the warroom.
func (h *WarroomHandler) Snooze(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	pid := domain.ProjectID(r.PathValue("id"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var dur time.Duration
	switch r.FormValue("duration") {
	case "30m":
		dur = 30 * time.Minute
	case "1h":
		dur = 1 * time.Hour
	case "2h":
		dur = 2 * time.Hour
	default:
		http.Error(w, "duration must be 30m|1h|2h", http.StatusBadRequest)
		return
	}
	if err := h.meta.SnoozeProject(r.Context(), orgID, pid, time.Now().UTC().Add(dur)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(pid)+"/warroom", http.StatusSeeOther)
}

// SnoozeCancel handles POST /projects/{id}/snooze/cancel.
func (h *WarroomHandler) SnoozeCancel(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	pid := domain.ProjectID(r.PathValue("id"))
	if err := h.meta.SnoozeProject(r.Context(), orgID, pid, time.Time{}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(pid)+"/warroom", http.StatusSeeOther)
}

// Show renders the Warroom at GET /projects/{id}/warroom.
func (h *WarroomHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	p, err := h.meta.GetProject(r.Context(), orgID, pid)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	now := time.Now().UTC()
	cards := []Card{
		h.uptimeCard(r.Context(), orgID, pid),
		h.errorsCard(r.Context(), orgID, pid, now),
		h.logsCard(r.Context(), orgID, pid, now),
		h.cronCard(r.Context(), orgID, pid, now),
		h.backupCard(r.Context(), orgID, pid, now),
		h.vitalsCard(r.Context(), orgID, pid, now),
		h.alertsCard(r.Context(), orgID, pid),
	}

	// Roll up to a single health header. CRIT if any card is crit, else WARN
	// if any is warn, else OK. Setup-state cards count as warn (project not
	// fully wired yet) — but not crit, so a brand-new project doesn't scream
	// red on first load.
	headerKind, headerLabel, headerSub := rollupHealth(cards, p)

	timeline := h.timeline(r.Context(), orgID, pid, now)

	// On-call rotations (org-scoped; every rotation surfaces on every project's
	// War Room — see the "workspaces" v2 gap in the rotations design doc).
	rotations := h.rotationsForWidget(r.Context(), orgID, now)

	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	baselining := IsBaselining(p.CreatedAt, now)
	data := map[string]any{
		"User":             uid,
		"UserEmail":        email,
		"OrgID":            orgID,
		"Project":          p,
		"Now":              now,
		"HeaderKind":       headerKind,  // ok|warn|crit
		"HeaderLabel":      headerLabel, // "ALL SYSTEMS NOMINAL" etc.
		"HeaderSubtitle":   headerSub,
		"Cards":            cards,
		"Timeline":         timeline,
		"Rotations":        rotations,
		"Baselining":       baselining,
		"BaselineProgress": BaselineProgress(p.CreatedAt, now),
		"BaselinedAt":      p.CreatedAt.Add(BaselineWindow),
	}
	// The public URL carries the page's capability token, but a public page
	// exists to be shared and every member can already reach it from the
	// project. A draft (not served) page gets no link: it would 404.
	if h.status != nil {
		if page, err := h.status.GetStatusPageByProject(r.Context(), orgID, pid); err == nil && page != nil && page.PublicEnabled {
			data["StatusPageURL"] = "/status/" + page.Slug + "-" + page.PublicToken
		}
	}
	if tmpl, ok := h.tmpl["project_warroom"]; ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data = MergeChrome(r.Context(), data)
		_ = tmpl.ExecuteTemplate(w, "base", data)
		return
	}
	http.Error(w, "template not found: project_warroom", http.StatusInternalServerError)
}

func (h *WarroomHandler) uptimeCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID) Card {
	c := Card{Icon: "globe", Title: "Uptime & SSL", CTALabel: "View monitors", CTAURL: "/monitors?project=" + string(pid)}
	mons, _ := h.meta.ListPingMonitorsForProject(ctx, orgID, pid)
	var uptime []domain.PingMonitor
	for _, m := range mons {
		if domain.IsActiveMonitorKind(m.Kind) {
			uptime = append(uptime, m)
		}
	}
	if len(uptime) == 0 {
		c.BadgeKind = "setup"
		c.BadgeLabel = "SETUP"
		c.Primary = "Not configured"
		c.SetupHint = "Add a URL on the Monitors page to start checking uptime + SSL."
		return c
	}
	now := time.Now().UTC()
	down := 0
	waiting := 0
	tlsCrit := 0
	tlsWarn := 0
	var minTLSDays int = 9999
	for _, m := range uptime {
		last, _ := h.events.LastPing(ctx, m.OrgID, m.ID)
		// MonitorUnmeasured folds into the same "needs attention" bucket as
		// down/late here: the card's badge is a coarse aggregate, and an
		// unmeasured monitor is not confirmed healthy either. Only the
		// Monitors list gives it its own distinct label (D5).
		switch MonitorStateOf(m, last, now) {
		case MonitorDown, MonitorLate, MonitorUnmeasured:
			down++
		case MonitorWaiting:
			waiting++
		}
		if m.TLSExpiresAt != nil {
			days := int(m.TLSExpiresAt.Sub(now) / (24 * time.Hour))
			if days < minTLSDays {
				minTLSDays = days
			}
			switch {
			case days < 7:
				tlsCrit++
			case days < 30:
				tlsWarn++
			}
		}
	}
	switch {
	case down > 0:
		c.BadgeKind, c.BadgeLabel = "crit", "DOWN"
		c.Primary = fmt.Sprintf("%d / %d down", down, len(uptime))
	case waiting == len(uptime):
		c.BadgeKind, c.BadgeLabel = "setup", "WAITING"
		c.Primary = "Waiting for first probe"
	case tlsCrit > 0:
		c.BadgeKind, c.BadgeLabel = "crit", "SSL"
		c.Primary = fmt.Sprintf("SSL expires in %d d", minTLSDays)
	case tlsWarn > 0:
		c.BadgeKind, c.BadgeLabel = "warn", "SSL"
		c.Primary = fmt.Sprintf("SSL expires in %d d", minTLSDays)
	default:
		c.BadgeKind, c.BadgeLabel = "ok", "UP"
		c.Primary = fmt.Sprintf("%d / %d up", len(uptime), len(uptime))
	}
	if minTLSDays < 9999 {
		c.Secondary = fmt.Sprintf("Nearest SSL renewal · %d d", minTLSDays)
	} else {
		c.Secondary = fmt.Sprintf("%d monitor%s", len(uptime), plural(len(uptime)))
	}
	return c
}

func (h *WarroomHandler) errorsCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) Card {
	c := Card{Icon: "zap", Title: "Errors", CTALabel: "View error groups", CTAURL: "/errors?project=" + string(pid)}
	tokens, _ := h.meta.ListIngestTokens(ctx, orgID, pid)
	active := false
	for _, t := range tokens {
		if t.RevokedAt == nil && !t.IsPublic() {
			active = true
			break
		}
	}
	if !active {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "Not configured"
		c.SetupHint = "Generate an ingest token and copy the DSN into your Sentry SDK."
		return c
	}
	count24h, _ := h.events.CountErrorsInWindow(ctx, orgID, pid, now.Add(-24*time.Hour), now)

	// An ingest token existing is not evidence that ingestion works — every
	// project gets one at creation, so the SETUP branch above never fires in
	// practice and a project that has never received a single event used to
	// render a green OK. In a monitoring tool "no data" must never look like
	// "all good": that is how an outage goes unnoticed. Green here requires at
	// least one group to have ever existed.
	ever, _ := h.events.ListErrorGroups(ctx, domain.ErrorGroupQuery{
		OrgID: orgID, ProjectID: &pid, Limit: 1,
	})
	if len(ever) == 0 {
		c.BadgeKind, c.BadgeLabel = "setup", "NO DATA"
		c.Primary = "No events received"
		c.SetupHint = "Point your Sentry SDK at this project's DSN. The card turns green once the first event lands."
		return c
	}

	// Candidates for the signal: open, not snoozed, seen in the last 7 days.
	// A NEW group (first_seen < 7 d) was necessarily seen in that window, and
	// a RESURFACED one fired within the 48 h quiet window, so one query
	// covers both. Groups quiet for longer than a week are backlog, not news.
	weekAgo := now.Add(-errorsNewWindow)
	recent, _ := h.events.ListErrorGroups(ctx, domain.ErrorGroupQuery{
		OrgID: orgID, ProjectID: &pid, Status: "open",
		SnoozeFilter: "active", AsOf: &now, Since: &weekAgo, Limit: errorsSignalLimit,
	})
	var oldKeys []string
	for _, g := range recent {
		if !g.FirstSeen.After(weekAgo) {
			oldKeys = append(oldKeys, g.GroupKey)
		}
	}
	prior, _ := h.events.LastEventBeforePerGroup(ctx, orgID, pid, oldKeys, now.Add(-regressionQuietWindow))
	sig := errorsSignal(recent, prior, now)

	c.Primary = fmt.Sprintf("%d event%s · 24 h", count24h, plural64(count24h))
	switch {
	case sig.Unhandled() && sig.New > 0:
		c.BadgeKind, c.BadgeLabel = "warn", "NEW"
	case sig.Unhandled():
		c.BadgeKind, c.BadgeLabel = "warn", "REGRESSED"
	default:
		c.BadgeKind, c.BadgeLabel = "ok", "OK"
	}
	c.Secondary = sig.Describe(len(recent))
	return c
}

// errorsNewWindow is how long a group counts as NEW; the same 7 days
// ClassifyRegression uses, so the card and the Errors list's chips agree.
const errorsNewWindow = 7 * 24 * time.Hour

// errorsSignalLimit caps the candidate list read per card render. A project
// with more open groups seen this week has bigger problems than an exact
// count; the header still warns on the most recently seen ones.
const errorsSignalLimit = 200

// ErrorsSignal is what the Errors card reduces this week's open groups to.
// The Warroom header used to go WARNING on any open group, which on a real
// app is always, so it carried no signal. Now it warns on what changed and
// nobody handled: a NEW or RESURFACED group with no owner. Handled counts
// the new/regressed groups somebody has assigned — naming an owner is the
// error-group equivalent of acking an alert. Snoozed groups never reach
// this type, and groups that fire every day for weeks are background noise,
// not a change.
type ErrorsSignal struct {
	New, Regressed, Handled int
}

// Unhandled reports whether something changed that nobody owns yet.
func (s ErrorsSignal) Unhandled() bool { return s.New+s.Regressed > s.Handled }

// Describe is the card's secondary line. open is the number of open groups
// seen this week, so a green card still admits there is a backlog.
func (s ErrorsSignal) Describe(open int) string {
	if open == 0 {
		return "No open groups this week."
	}
	var parts []string
	if s.New > 0 {
		parts = append(parts, fmt.Sprintf("%d new", s.New))
	}
	if s.Regressed > 0 {
		parts = append(parts, fmt.Sprintf("%d regressed", s.Regressed))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%d open group%s this week · nothing new or regressed.", open, plural(open))
	}
	line := strings.Join(parts, " · ") + " this week"
	switch {
	case !s.Unhandled():
		return line + " · all assigned."
	case s.Handled > 0:
		return line + fmt.Sprintf(" · %d unassigned — see Errors list.", s.New+s.Regressed-s.Handled)
	default:
		return line + " · unassigned — see Errors list."
	}
}

// errorsSignal classifies this week's open, un-snoozed groups with the same
// ClassifyRegression rule the Errors list shows as NEW / RESURFACED chips.
// prior maps a group key to its last event before the quiet-window cutoff
// (LastEventBeforePerGroup); a group missing from it cannot be RESURFACED.
func errorsSignal(groups []domain.ErrorGroup, prior map[string]time.Time, now time.Time) ErrorsSignal {
	var s ErrorsSignal
	for _, g := range groups {
		switch domain.ClassifyRegression(g, now, regressionQuietWindow, prior[g.GroupKey]) {
		case domain.RegressionNew:
			s.New++
		case domain.RegressionResurfaced:
			s.Regressed++
		default:
			continue
		}
		if g.AssigneeUser != nil && *g.AssigneeUser != "" {
			s.Handled++
		}
	}
	return s
}

func (h *WarroomHandler) logsCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) Card {
	c := Card{Icon: "scroll", Title: "Logs", CTALabel: "Open logs", CTAURL: "/logs?project=" + string(pid)}
	logs, _ := h.events.SearchLogs(ctx, domain.LogQuery{
		OrgID: orgID, ProjectID: pid, Since: now.Add(-7 * 24 * time.Hour), Until: now, Limit: 1,
	})
	if len(logs) == 0 {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "No logs yet"
		c.SetupHint = "Forward JSON logs to POST /v1/logs/app — see the Logs page for a sample curl."
		return c
	}
	last := logs[0].Timestamp
	age := now.Sub(last)
	switch {
	case age < 2*time.Minute:
		c.BadgeKind, c.BadgeLabel = "ok", "ACTIVE"
	case age < 1*time.Hour:
		c.BadgeKind, c.BadgeLabel = "ok", "RECENT"
	case age < 24*time.Hour:
		c.BadgeKind, c.BadgeLabel = "warn", "STALE"
	default:
		c.BadgeKind, c.BadgeLabel = "warn", "QUIET"
	}
	rateWindow := 5 * time.Minute
	count, _ := h.events.CountLogsInWindow(ctx, orgID, pid, now.Add(-rateWindow), now)
	perMin := float64(count) / rateWindow.Minutes()
	c.Primary = fmt.Sprintf("%.1f /min", perMin)
	c.Secondary = "Last log · " + domain.HumanAgo(age)
	return c
}

// cronCard is the legacy "Backups / cron" tile renamed to make room for the
// real Backup feature; it still reports cron-monitor heartbeat health.
func (h *WarroomHandler) cronCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) Card {
	return h.backupsCard(ctx, orgID, pid, now)
}

// backupCard renders the dedicated Backup tile from BackupStore data.
func (h *WarroomHandler) backupCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) Card {
	c := Card{Icon: "database", Title: "Backups", CTALabel: "View backups", CTAURL: "/backups?project=" + string(pid)}
	if h.backups == nil {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "Not configured"
		c.SetupHint = "Backup ingest is disabled in this deployment."
		return c
	}
	summaries, _ := h.backups.SummariseSources(ctx, orgID, pid, now)
	if len(summaries) == 0 {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "No backups recorded"
		c.SetupHint = "Pipe job output to POST /v1/backup/report — see the Backups page for a copy-paste cron line."
		return c
	}
	var late int
	var newest *time.Time
	for _, s := range summaries {
		if s.IsLate {
			late++
		}
		if s.LastReportAt != nil && (newest == nil || s.LastReportAt.After(*newest)) {
			newest = s.LastReportAt
		}
	}
	if late > 0 {
		c.BadgeKind, c.BadgeLabel = "warn", "LATE"
		c.Primary = fmt.Sprintf("%d / %d sources late", late, len(summaries))
	} else {
		c.BadgeKind, c.BadgeLabel = "ok", "OK"
		c.Primary = fmt.Sprintf("%d sources OK", len(summaries))
	}
	if newest != nil {
		c.Secondary = "Last backup · " + domain.HumanAgo(now.Sub(*newest))
	}
	return c
}

func (h *WarroomHandler) backupsCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) Card {
	c := Card{Icon: "clock", Title: "Cron heartbeats", CTALabel: "View cron monitors", CTAURL: "/monitors?project=" + string(pid)}
	mons, _ := h.meta.ListPingMonitorsForProject(ctx, orgID, pid)
	var crons []domain.PingMonitor
	for _, m := range mons {
		if m.Kind == "cron" {
			crons = append(crons, m)
		}
	}
	if len(crons) == 0 {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "Not configured"
		c.SetupHint = "Add a cron monitor on the Monitors page, then curl its ping URL at the end of each job."
		return c
	}
	late := 0
	waiting := 0
	var newest *time.Time
	for _, m := range crons {
		last, _ := h.events.LastPing(ctx, m.OrgID, m.ID)
		switch MonitorStateOf(m, last, now) {
		case MonitorDown, MonitorLate, MonitorUnmeasured:
			late++
		case MonitorWaiting:
			waiting++
		}
		if last != nil && (newest == nil || last.Timestamp.After(*newest)) {
			t := last.Timestamp
			newest = &t
		}
	}
	switch {
	case late > 0:
		c.BadgeKind, c.BadgeLabel = "warn", "LATE"
		c.Primary = fmt.Sprintf("%d / %d late", late, len(crons))
	case waiting == len(crons):
		c.BadgeKind, c.BadgeLabel = "setup", "WAITING"
		c.Primary = "Waiting for first ping"
	default:
		c.BadgeKind, c.BadgeLabel = "ok", "OK"
		c.Primary = fmt.Sprintf("%d / %d on time", len(crons), len(crons))
	}
	if newest != nil {
		c.Secondary = "Last ping · " + domain.HumanAgo(now.Sub(*newest))
	} else {
		c.Secondary = "No pings recorded yet."
	}
	return c
}

// vitalsCard summarises real kissops-agent telemetry for this project.
// Status escalation: any host stale > 15 min → CRIT; any RAID degraded or any
// disk/inodes > 85 % or any host stale > 5 min → WARN; otherwise OK.
// Primary line shows worst-of CPU/Mem/Disk across hosts; secondary line shows
// host count + container count + stale count when relevant.
func (h *WarroomHandler) vitalsCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) Card {
	c := Card{Icon: "server", Title: "Server vitals", CTALabel: "View hosts", CTAURL: "/hosts?project=" + string(pid)}
	view, _ := h.meta.ListProjectHosts(ctx, orgID, pid)
	hosts := view.Hosts
	if len(hosts) == 0 {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "No hosts reporting"
		c.SetupHint = "Install the kissops-agent on a Linux host pointing at this project's ingest token."
		return c
	}
	vitals, _ := h.events.ListLatestVitals(ctx, orgID, pid)
	// Linked hosts' metrics live under their owning project; fetch by agent_id.
	if ids := LinkedAgentIDs(view); len(ids) > 0 {
		if extra, err := h.events.ListLatestVitalsForAgents(ctx, orgID, ids); err == nil {
			vitals = append(vitals, extra...)
		}
	}
	byAgent := make(map[string]domain.HostVitalsLatest, len(vitals))
	for _, v := range vitals {
		byAgent[v.AgentID] = v
	}
	hw, _ := h.events.LatestHardwarePerHost(ctx, orgID, pid)

	var (
		offline         int
		lagging         int
		degradedRAID    int
		highDisk        int
		worstCPU        float64
		worstMem        float64
		worstDisk       float64
		totalContainers int
	)
	for _, host := range hosts {
		v, hasMetrics := byAgent[host.AgentID]
		var age time.Duration
		if hasMetrics {
			age = now.Sub(v.Timestamp)
		} else {
			age = now.Sub(host.LastSeen)
		}
		switch {
		case age > 15*time.Minute:
			offline++
		case age > 5*time.Minute:
			lagging++
		}
		if hasMetrics {
			if v.CPUPct > worstCPU {
				worstCPU = v.CPUPct
			}
			if v.MemPct > worstMem {
				worstMem = v.MemPct
			}
			if v.DiskPct > worstDisk {
				worstDisk = v.DiskPct
			}
			if v.DiskPct > 85 || v.InodesPct > 85 {
				highDisk++
			}
			totalContainers += len(v.Containers)
		}
		if check, ok := hw[host.AgentID]; ok && check.Degraded() {
			degradedRAID++
		}
	}

	switch {
	case offline > 0:
		c.BadgeKind, c.BadgeLabel = "crit", "OFFLINE"
	case degradedRAID > 0 || highDisk > 0 || lagging > 0:
		c.BadgeKind, c.BadgeLabel = "warn", "WARN"
	default:
		c.BadgeKind, c.BadgeLabel = "ok", "OK"
	}

	c.Primary = fmt.Sprintf("CPU %.0f%% · MEM %.0f%% · DISK %.0f%%", worstCPU, worstMem, worstDisk)

	parts := []string{fmt.Sprintf("%d host%s", len(hosts), plural(len(hosts)))}
	if totalContainers > 0 {
		parts = append(parts, fmt.Sprintf("%d container%s", totalContainers, plural(totalContainers)))
	}
	if offline > 0 {
		parts = append(parts, fmt.Sprintf("%d offline", offline))
	} else if lagging > 0 {
		parts = append(parts, fmt.Sprintf("%d lagging", lagging))
	}
	if degradedRAID > 0 {
		parts = append(parts, fmt.Sprintf("RAID degraded on %d", degradedRAID))
	}
	if highDisk > 0 {
		parts = append(parts, fmt.Sprintf("disk > 85%% on %d", highDisk))
	}
	c.Secondary = strings.Join(parts, " · ")
	return c
}

// alertsCard surfaces real-time triage state for this project: how many
// alerts are open right now, and how many of those have no assignee. The
// "unassigned" count is the actionable signal — if it's > 0, someone on
// the team needs to grab a ticket. CTA jumps straight to the Alerts page
// (chrome scope already narrows to the active project).
//
// If the routing pipeline isn't armed (no channels, or default policy has
// empty stages), we surface that as a SETUP hint instead — because zero
// open alerts in an unarmed project is misleading (it might just mean
// nothing is reaching you).
func (h *WarroomHandler) alertsCard(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID) Card {
	// Preserve project scope on the CTA so /alerts narrows to this project
	// (chrome reads ?project= as the active-project source for org-wide pages).
	c := Card{Icon: "bell", Title: "Alerts", CTALabel: "View alerts", CTAURL: "/alerts?project=" + string(pid)}

	// SETUP check first — if the project can't actually receive alerts,
	// the "0 open" number below would be misleading.
	channels, _ := h.meta.ListNotificationChannels(ctx, orgID)
	def, _ := h.meta.GetDefaultEscalationPolicy(ctx, orgID)
	armed := false
	if def != nil {
		for _, s := range def.Stages {
			if len(s.ChannelIDs) > 0 || len(s.UserIDs) > 0 || len(s.OnCallTargets) > 0 {
				armed = true
				break
			}
		}
	}
	if len(channels) == 0 || !armed {
		c.BadgeKind, c.BadgeLabel = "setup", "SETUP"
		c.Primary = "Routing not armed"
		if len(channels) == 0 {
			c.SetupHint = "Add a notification channel (email, Slack, or webhook) on the Channels page."
		} else {
			c.SetupHint = "Open Policies and assign channels, users, or an on-call rotation to at least one stage of the default policy."
		}
		c.CTALabel, c.CTAURL = "View policies", "/policies"
		return c
	}

	// Armed: show live open + unassigned counts.
	open, _ := h.meta.ListAlertsForProject(ctx, orgID, pid, "open", 0, 500)
	n := len(open)
	unassigned := 0
	for _, a := range open {
		if a.AssignedTo == nil {
			unassigned++
		}
	}
	// "QUIET / all clear" is a claim about a paging path that may never have
	// carried anything. Until one alert has actually fired for this project,
	// zero open alerts is an absence of evidence, not evidence of health.
	if n == 0 {
		everFired, _ := h.meta.ListAlertsForProject(ctx, orgID, pid, "", 0, 1)
		if len(everFired) == 0 {
			c.BadgeKind, c.BadgeLabel = "setup", "UNPROVEN"
			c.Primary = "Nothing has fired yet"
			c.SetupHint = "No alert has ever reached this project. Send a test notification from Channels to prove the path works."
			c.CTALabel, c.CTAURL = "Test a channel", "/channels"
			return c
		}
	}

	switch {
	case n == 0:
		c.BadgeKind, c.BadgeLabel = "ok", "QUIET"
		c.Primary = "0 open"
		c.Secondary = "all clear"
	case unassigned > 0:
		c.BadgeKind, c.BadgeLabel = "crit", "ACTION"
		c.Primary = fmt.Sprintf("%d open", n)
		c.Secondary = fmt.Sprintf("%d unassigned — needs an owner", unassigned)
	default:
		c.BadgeKind, c.BadgeLabel = "warn", "TRIAGED"
		c.Primary = fmt.Sprintf("%d open", n)
		c.Secondary = "all assigned"
	}
	return c
}

func (h *WarroomHandler) timeline(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, now time.Time) []TimelineEntry {
	since := now.Add(-24 * time.Hour)
	entries := make([]TimelineEntry, 0, 40)

	// Recent error groups (use LastSeen as the timeline anchor).
	groups, _ := h.events.ListErrorGroups(ctx, domain.ErrorGroupQuery{
		OrgID: orgID, ProjectID: &pid, Since: &since, Until: &now, Limit: 20,
	})
	for _, g := range groups {
		entries = append(entries, TimelineEntry{
			At:      g.LastSeen,
			Kind:    "error",
			Message: fmt.Sprintf("%s · %d event%s", truncate(g.Title, 90), g.EventCount, plural64(g.EventCount)),
		})
	}

	// Recent alerts. ListAlerts is org-scoped; filter to this project.
	alerts, _ := h.meta.ListAlerts(ctx, orgID, "", 0, 50)
	for _, a := range alerts {
		if a.ProjectID != pid {
			continue
		}
		if a.LastFiredAt.Before(since) {
			continue
		}
		msg := fmt.Sprintf("[%s] %s", a.Severity, truncate(a.Title, 90))
		entries = append(entries, TimelineEntry{At: a.LastFiredAt, Kind: "alert", Message: msg})
		if a.ResolvedAt != nil && a.ResolvedAt.After(since) {
			entries = append(entries, TimelineEntry{
				At: *a.ResolvedAt, Kind: "alert",
				Message: "Resolved · " + truncate(a.Title, 90),
			})
		}
	}

	// Releases observed in the last 24h: error_events.release merged with
	// the deploys table (POST /v1/deploys).
	// We surface up to 10; on a busy project we'd rather render multiple
	// markers than collapse to "many deploys" — agencies use this for
	// post-mortems where each SHA matters.
	releases, _ := h.events.ListProjectReleases(ctx, orgID, pid, since, 10)
	for _, rel := range releases {
		entries = append(entries, TimelineEntry{
			At:      rel.FirstSeenAt,
			Kind:    "deploy",
			Message: deployMessage(rel),
		})
	}

	// Cron / uptime monitor "late" events: derive from current state. The
	// PingStore doesn't expose a richer event history yet, so we synthesise
	// one entry per currently-late monitor stamped at LastPing.
	mons, _ := h.meta.ListPingMonitorsForProject(ctx, orgID, pid)
	for _, m := range mons {
		last, _ := h.events.LastPing(ctx, m.OrgID, m.ID)
		var stampedAt time.Time
		switch {
		case last != nil:
			stampedAt = last.Timestamp
		default:
			stampedAt = m.CreatedAt
		}
		if stampedAt.Before(since) {
			continue
		}
		if MonitorStateOf(m, last, now) == MonitorLate {
			entries = append(entries, TimelineEntry{
				At: stampedAt, Kind: "uptime", Active: domain.IsActiveMonitorKind(m.Kind),
				Message: fmt.Sprintf("%s · late ping (expected every %s)", m.Name, domain.HumanDur(m.ExpectedEvery)),
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].At.After(entries[j].At) })
	if len(entries) > 20 {
		entries = entries[:20]
	}
	return entries
}

// rollupHealth turns the 6 cards into a single (kind, label, subtitle) tuple
// for the page header. Order of escalation: crit > warn > setup > ok.
func rollupHealth(cards []Card, p *domain.Project) (kind, label, sub string) {
	hasCrit := false
	hasWarn := false
	hasSetup := false
	for _, c := range cards {
		switch c.BadgeKind {
		case "crit":
			hasCrit = true
		case "warn":
			hasWarn = true
		case "setup":
			hasSetup = true
		}
	}
	switch {
	case hasCrit:
		// Name what is on fire. "See red cards below" made the reader hunt for
		// a card that might be off-screen — and gave no clue when the header
		// and the cards disagreed.
		return "crit", "CRITICAL", "On fire: " + joinCardTitles(cards, "crit") + "."
	case hasWarn:
		return "warn", "WARNING", "Degraded: " + joinCardTitles(cards, "warn") + "."
	case hasSetup:
		// "setup", not "warn": a project that is not wired yet is not degraded,
		// and returning warn here made the Warroom header read WARNING while
		// the home grid showed the same project as a neutral SETUP.
		return "setup", "SETUP IN PROGRESS",
			"Not reporting yet: " + joinCardTitles(cards, "setup") + "."
	default:
		return "ok", "ALL SYSTEMS NOMINAL",
			fmt.Sprintf("Project %s · everything reporting healthy.", p.Slug)
	}
}

// joinCardTitles lists the cards currently in the given state, so a header can
// name the problem instead of telling the reader to go looking for it.
func joinCardTitles(cards []Card, kind string) string {
	var titles []string
	for _, c := range cards {
		if c.BadgeKind == kind {
			titles = append(titles, c.Title)
		}
	}
	if len(titles) == 0 {
		return "no cards"
	}
	return strings.Join(titles, ", ")
}

// --- tiny helpers ---

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
func plural64(n int64) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// deployMessage words a deploy marker: an unnamed one is just "deploy".
func deployMessage(rel domain.ProjectRelease) string {
	if rel.Unnamed {
		return "deploy"
	}
	return "release " + truncate(rel.Release, 90) + " deployed"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// rotationWidgetRow is the per-rotation payload the warroom template
// consumes. ALL timestamps are pre-formatted in the rotation's local
// timezone so the template renders one consistent clock — never a mix
// of UTC and CEST in the same card.
type rotationWidgetRow struct {
	ID                domain.RotationID
	Name              string
	Cadence           string
	HandoffDay        string
	HandoffTime       string
	Timezone          string
	PrimaryEmail      string
	OverrideID        domain.RotationOverrideID
	NextHandoffLocal  string // e.g. "Mon May 18, 09:00 CEST"
	OverrideEndsLocal string // empty when no active override
	HandoffHeader     string // e.g. "Handoffs Mondays 09:00 CEST" — one-time clarifier
	// Round is one entry per roster member: their next on-duty window
	// (or the in-progress one for the current primary). Powers the
	// "Schedule" expand on the War Room card.
	Round []rotationRoundEntry
}

// rotationRoundEntry is one row in the per-rotation schedule expand.
// Range is date-only ("May 11 → 18"); the time-of-day is shown once in
// the section header to avoid repeating "09:00 CEST" on every row.
type rotationRoundEntry struct {
	Email     string
	DateRange string // e.g. "Mon May 11 → 18" or "Mon May 25 → Jun 1"
	IsCurrent bool
}

// rotationsForWidget builds the on-call section for the War Room. One row
// per org-rotation, with the current primary on-call resolved (override-
// aware), the next-handoff timestamp pre-computed, and a per-member
// schedule for the upcoming round.
func (h *WarroomHandler) rotationsForWidget(ctx context.Context, orgID domain.OrgID, now time.Time) []rotationWidgetRow {
	rots, err := h.meta.ListRotations(ctx, orgID)
	if err != nil {
		return nil
	}
	out := make([]rotationWidgetRow, 0, len(rots))
	for _, rot := range rots {
		loc, err := time.LoadLocation(rot.Timezone)
		if err != nil {
			loc = time.UTC
		}
		nextHandoff := domain.NextHandoffAfter(&rot, now)
		row := rotationWidgetRow{
			ID:               rot.ID,
			Name:             rot.Name,
			Cadence:          rot.Cadence,
			HandoffDay:       rot.HandoffDay,
			HandoffTime:      rot.HandoffTime,
			Timezone:         rot.Timezone,
			NextHandoffLocal: nextHandoff.In(loc).Format("Mon Jan 2, 15:04 MST"),
			HandoffHeader:    rotationHandoffHeader(&rot, loc),
		}
		if uid, err := h.meta.ResolveOnCall(ctx, orgID, rot.ID, 0, now); err == nil && uid != nil {
			if u, err := h.meta.GetUserByID(ctx, *uid); err == nil && u != nil {
				row.PrimaryEmail = u.Email
			}
		}
		if overrides, err := h.meta.ListActiveOverrides(ctx, orgID, rot.ID, now); err == nil && len(overrides) > 0 {
			row.OverrideID = overrides[0].ID
			row.OverrideEndsLocal = overrides[0].EndsAt.In(loc).Format("Mon Jan 2, 15:04 MST")
		}
		row.Round = h.buildRotationRound(ctx, &rot, now)
		out = append(out, row)
	}
	return out
}

// rotationHandoffHeader produces the human-readable "handoffs happen at"
// summary for the rotation, in its own timezone:
//
//	"Handoffs every Monday at 09:00 CEST"  (weekly)
//	"Handoffs daily at 09:00 CEST"         (daily)
//
// The CEST/CET label is derived from `at the rotation's anchor moment` so
// it reflects the live tz abbreviation (CEST in summer, CET in winter).
func rotationHandoffHeader(r *domain.Rotation, loc *time.Location) string {
	// Use the anchor as the reference instant for the tz abbreviation.
	zoneName, _ := r.AnchorAt.In(loc).Zone()
	if r.Cadence == domain.RotationCadenceDaily {
		return fmt.Sprintf("Handoffs daily at %s %s", r.HandoffTime, zoneName)
	}
	day := r.HandoffDay
	if day != "" {
		// Title-case the day for display.
		day = strings.ToUpper(day[:1]) + day[1:]
	}
	return fmt.Sprintf("Handoffs every %s at %s %s", day, r.HandoffTime, zoneName)
}

// buildRotationRound assembles N windows (one per roster member) covering
// the current shift + the next N-1 future shifts. Each member appears
// exactly once because the next N handoffs go through one full cycle.
// All timestamps are pre-formatted in the rotation's local timezone so
// the template can stay dumb.
func (h *WarroomHandler) buildRotationRound(ctx context.Context, rot *domain.Rotation, now time.Time) []rotationRoundEntry {
	n := len(rot.UserIDs)
	if n == 0 {
		return nil
	}
	loc, err := time.LoadLocation(rot.Timezone)
	if err != nil {
		loc = time.UTC
	}
	// rangeLabel formats a window as "Mon May 11 → 18" (same month) or
	// "Mon May 25 → Jun 1" (cross-month). The time-of-day is omitted
	// because the rotation header already says when handoffs happen.
	rangeLabel := func(start, end time.Time) string {
		s := start.In(loc)
		e := end.In(loc)
		if s.Month() == e.Month() && s.Year() == e.Year() {
			return fmt.Sprintf("%s → %d", s.Format("Mon Jan 2"), e.Day())
		}
		return fmt.Sprintf("%s → %s", s.Format("Mon Jan 2"), e.Format("Jan 2"))
	}

	// Resolve emails once for every roster member.
	emails := map[domain.UserID]string{}
	for _, uid := range rot.UserIDs {
		if u, err := h.meta.GetUserByID(ctx, uid); err == nil && u != nil {
			emails[uid] = u.Email
		} else {
			emails[uid] = string(uid)
		}
	}

	// Current window.
	currentStart := domain.CurrentShiftStart(rot, now)
	if currentStart.IsZero() {
		return nil
	}
	currentIdx := domain.ResolveOnCallIndex(rot, 0, now)
	if currentIdx < 0 || currentIdx >= n {
		return nil
	}
	changes := domain.NextShiftChanges(rot, now, n)
	if len(changes) == 0 {
		return nil
	}

	out := make([]rotationRoundEntry, 0, n)
	out = append(out, rotationRoundEntry{
		Email:     emails[rot.UserIDs[currentIdx]],
		DateRange: rangeLabel(currentStart, changes[0].At),
		IsCurrent: true,
	})
	// Pair changes[i] (window-start) with changes[i+1] (window-end) for
	// each of the remaining n-1 windows.
	for i := 0; i < n-1; i++ {
		if i+1 >= len(changes) {
			break
		}
		out = append(out, rotationRoundEntry{
			Email:     emails[changes[i].UserID],
			DateRange: rangeLabel(changes[i].At, changes[i+1].At),
		})
	}
	return out
}
