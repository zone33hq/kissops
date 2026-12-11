// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/probes"
)

// TriggerFiring describes one currently-firing condition. Returned by triggers
// each tick. The evaluator turns each unique DedupKey into either a new alert
// (if no open one exists) or a fired_count bump.
type TriggerFiring struct {
	DedupKey    string
	Severity    domain.AlertSeverity
	Title       string
	Summary     string
	TriggerKind string
	ProjectID   domain.ProjectID
	Payload     []byte
	// RoutingKey, when non-nil, overrides the policy resolution: the evaluator
	// passes it to ResolvePolicyForOpen instead of nil. Used by per-group
	// thresholds so the user-chosen routing key (and its policy) wins over the
	// project default. Most triggers leave this nil.
	RoutingKey *domain.RoutingKeyID
	// MonitorID, when non-nil, links the resulting Alert back to the source
	// PingMonitor. Set by CronMissed and UptimeDown; nil for other triggers.
	MonitorID *domain.PingMonitorID
}

// TriggerDeps is the narrow interface set each trigger needs.
type TriggerDeps struct {
	LatePings       LatePingsLister
	ErrorCount      ErrorCounter
	LastPing        LastPingProbe
	LateBackups     LateBackupsLister
	ShrunkBackups   ShrunkBackupsLister
	ErrorGroupRules ErrorGroupRuleSource
	ArchiveHealth   domain.ArchiveHealthSource
	ExposedTokens   ExposedTokenLister
	Hosts           HostLiveness
	// Maintenance, when set, backs MaintenanceStalled. Nil disables it.
	Maintenance *MaintenanceWatch
}

// ErrorGroupRuleSource backs the per-group threshold trigger: list the groups
// with active rules, and count recent events for one of them.
type ErrorGroupRuleSource interface {
	ListGroupsWithThreshold(ctx context.Context, orgID domain.OrgID, asOf time.Time) ([]domain.ErrorGroup, error)
	CountGroupEventsSince(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, since time.Time) (int64, error)
}

type LateBackupsLister interface {
	ListLateBackups(ctx context.Context, orgID domain.OrgID, now time.Time) ([]domain.LateBackup, error)
}

// ShrunkBackupsLister reports backup sources whose newest report collapsed
// against their own recent history.
type ShrunkBackupsLister interface {
	ListShrunkBackups(ctx context.Context, orgID domain.OrgID) ([]domain.ShrunkBackup, error)
}

type LatePingsLister interface {
	ListLatePings(ctx context.Context, orgID domain.OrgID, asOf time.Time) ([]domain.PingMonitor, error)
}

type ErrorCounter interface {
	CountErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error)
	CountBrowserErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error)
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
}

type LastPingProbe interface {
	// RecentPings returns a monitor's n newest probe results, newest first.
	// UptimeDown needs a window rather than just the last one, because a
	// single failure is not allowed to page anybody (see
	// uptimeConfirmSamples).
	RecentPings(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID, n int) ([]domain.PingEvent, error)
	ListActiveMonitors(ctx context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error)
}

// uptimeConfirmSamples is how many consecutive failed probes must be on record
// before UptimeDown pages anyone: three, which at the 60s probe cadence is
// roughly three minutes of confirmed failure. A single blip — a DNS hiccup, one
// dropped SYN — costs a monitor one failed sample in its SLA figure and wakes
// nobody.
//
// Count-based on purpose, not wall-clock: no timestamp arithmetic to get wrong
// when a tick is late or the process restarted, and it reads the same window
// shape uptimeLiveSignal already uses. The trade-off is accepted and
// deliberate: time-to-first-alert on a real outage is ~3 minutes, not ~1.
//
// Asymmetric by design. Clearing is not damped: the evaluator auto-resolves as
// soon as the condition stops firing, so one 'ok' resolves the alert on the
// next 30s tick. A recovery needs no confirmation.
const uptimeConfirmSamples = 3

// CronMissed: every late ping monitor of kind=cron is firing.
func CronMissed(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.LatePings == nil {
		return nil
	}
	// Scoped in SQL rather than filtered in Go: this runs once per org per
	// tick, and the unscoped version scanned every monitor on the instance
	// each time.
	mons, err := d.LatePings.ListLatePings(ctx, orgID, now)
	if err != nil {
		return nil
	}
	out := make([]TriggerFiring, 0, len(mons))
	for _, m := range mons {
		if m.Kind != "cron" {
			continue
		}
		mid := m.ID
		out = append(out, TriggerFiring{
			DedupKey:    "cron_missed:" + string(m.ID),
			Severity:    domain.SeverityError,
			Title:       fmt.Sprintf("Cron monitor late: %s", m.Name),
			Summary:     fmt.Sprintf("No ping received within %s (+%s grace) for monitor %s.", domain.HumanDur(m.ExpectedEvery), domain.HumanDur(m.GraceWindow), m.Name),
			TriggerKind: "cron_missed",
			ProjectID:   m.ProjectID,
			MonitorID:   &mid,
		})
	}
	return out
}

// ErrorSpike: >10 new error events in the last 5 minutes for a project.
const errorSpikeThreshold = 10
const errorSpikeWindow = 5 * time.Minute

func ErrorSpike(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.ErrorCount == nil {
		return nil
	}
	projects, err := d.ErrorCount.ListProjects(ctx, orgID)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, p := range projects {
		n, err := d.ErrorCount.CountErrorsInWindow(ctx, orgID, p.ID, now.Add(-errorSpikeWindow), now)
		if err != nil {
			continue
		}
		if n > errorSpikeThreshold {
			summary := fmt.Sprintf("%d new error events in the last %s (threshold %d).", n, domain.HumanDur(errorSpikeWindow), errorSpikeThreshold)
			if b, err := d.ErrorCount.CountBrowserErrorsInWindow(ctx, orgID, p.ID, now.Add(-errorSpikeWindow), now); err == nil && b > 0 {
				summary = fmt.Sprintf("%d new error events in the last %s, %d of them from browsers (threshold %d).", n, domain.HumanDur(errorSpikeWindow), b, errorSpikeThreshold)
			}
			out = append(out, TriggerFiring{
				DedupKey:    "error_spike:" + string(p.ID),
				Severity:    domain.SeverityError,
				Title:       fmt.Sprintf("Error spike in %s", p.Name),
				Summary:     summary,
				TriggerKind: "error_spike",
				ProjectID:   p.ID,
			})
		}
	}
	return out
}

// UptimeDown: for each actively-probed monitor (uptime, tcp, dns, ...), fires
// when the uptimeConfirmSamples newest probe results are all 'fail'. Despite
// the name, this covers every active kind, not just uptime — see
// ListActiveMonitors.
//
// A monitor with fewer than uptimeConfirmSamples results on record never fires:
// one created a minute ago cannot be "confirmed down", and its first probe
// failing while the service was merely starting up is not an incident.
func UptimeDown(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.LastPing == nil {
		return nil
	}
	mons, err := d.LastPing.ListActiveMonitors(ctx, orgID)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, m := range mons {
		recent, err := d.LastPing.RecentPings(ctx, orgID, m.ID, uptimeConfirmSamples)
		if err != nil || len(recent) < uptimeConfirmSamples {
			continue
		}
		confirmed := true
		for _, p := range recent {
			// Anything that is not an outright failure clears the window:
			// 'ok' obviously, and 'start' too — a cron-shaped heartbeat is
			// neither a success nor a failure of anything.
			if p.Status != "fail" {
				confirmed = false
				break
			}
		}
		if confirmed {
			last := &recent[0]
			mid := m.ID
			out = append(out, TriggerFiring{
				DedupKey:    "uptime_down:" + string(m.ID),
				Severity:    domain.SeverityCritical,
				Title:       fmt.Sprintf("Uptime monitor down: %s", m.Name),
				Summary:     downSummary(m, last),
				TriggerKind: "uptime_down",
				ProjectID:   m.ProjectID,
				MonitorID:   &mid,
			})
		}
	}
	return out
}

// downSummary describes a failing probe: the subject is the kind's own
// Target (the URL for uptime, "db.internal:5432" for tcp, "A example.com"
// for dns) and the reason is the last ping's Detail ("connection refused",
// "NXDOMAIN", ...) — the one line every Kind.Probe already writes for a fail
// result. A Detail-less row (a ping recorded before that column existed, or
// an unregistered kind) falls back to the original HTTP-shaped sentence.
func downSummary(m domain.PingMonitor, last *domain.PingEvent) string {
	if last.Detail != "" {
		subject := m.URL
		if k, ok := probes.Lookup(m.Kind); ok {
			subject = k.Target(probes.ConfigFor(m))
		}
		return fmt.Sprintf("Probe of %s failed: %s.", subject, last.Detail)
	}
	return fmt.Sprintf("HTTP probe of %s returned status %s.", m.URL, last.Status)
}

// TLS expiry thresholds for uptime monitors. Hardcoded for v1.
const (
	tlsWarnDays     = 30
	tlsCriticalDays = 7
)

// TLSExpiring: for each HTTPS uptime monitor with a known TLSExpiresAt, fire a
// warning when the cert has <30 days left and a critical when <7 days or expired.
// Same dedup_key across both severities so re-firing promotes severity in-place;
// when the cert is renewed and pushes past 30 days, the evaluator auto-resolves.
func TLSExpiring(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.LastPing == nil {
		return nil
	}
	mons, err := d.LastPing.ListActiveMonitors(ctx, orgID)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, m := range mons {
		if m.TLSExpiresAt == nil {
			continue
		}
		remaining := m.TLSExpiresAt.Sub(now)
		days := int(remaining / (24 * time.Hour))
		if days >= tlsWarnDays {
			continue
		}
		sev := domain.SeverityWarning
		summary := fmt.Sprintf("Certificate for %s expires in %d days (%s).", m.URL, days, m.TLSExpiresAt.UTC().Format("2006-01-02"))
		if remaining <= 0 {
			sev = domain.SeverityCritical
			summary = fmt.Sprintf("Certificate for %s expired on %s.", m.URL, m.TLSExpiresAt.UTC().Format("2006-01-02"))
		} else if days < tlsCriticalDays {
			sev = domain.SeverityCritical
		}
		out = append(out, TriggerFiring{
			DedupKey:    "tls_expiring:" + string(m.ID),
			Severity:    sev,
			Title:       fmt.Sprintf("TLS cert needs renewal: %s", m.Name),
			Summary:     summary,
			TriggerKind: "tls_expiring",
			ProjectID:   m.ProjectID,
		})
	}
	return out
}

// BackupLate: for each backup_schedule whose last report is older than
// expected_every + grace_window (or has none), fire a warning. Auto-resolves
// when the next on-time report arrives.
func BackupLate(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.LateBackups == nil {
		return nil
	}
	rows, err := d.LateBackups.ListLateBackups(ctx, orgID, now)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, lb := range rows {
		var summary string
		if lb.LastReportAt == nil {
			summary = fmt.Sprintf("No backup '%s' has been recorded yet (expected every %s).", lb.Source, domain.HumanDur(lb.ExpectedEvery))
		} else {
			age := now.Sub(*lb.LastReportAt)
			summary = fmt.Sprintf("Backup '%s' is late: last seen %s ago, expected every %s.", lb.Source, domain.HumanDur(age), domain.HumanDur(lb.ExpectedEvery))
		}
		out = append(out, TriggerFiring{
			DedupKey:    fmt.Sprintf("backup-late:%s:%s", lb.ProjectID, lb.Source),
			Severity:    domain.SeverityWarning,
			Title:       fmt.Sprintf("Backup '%s' is late", lb.Source),
			Summary:     summary,
			TriggerKind: "backup_late",
			ProjectID:   lb.ProjectID,
		})
	}
	return out
}

// BackupShrunk: a source whose newest report is less than half the median of
// its recent history. This is the failure BackupLate cannot see — the job still
// runs, still reports on time, and dumps an empty database.
//
// Severity is error rather than warning: a late backup is a schedule problem
// you fix tomorrow, a silently empty one is data you have already lost and do
// not know it.
func BackupShrunk(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, _ time.Time) []TriggerFiring {
	if d == nil || d.ShrunkBackups == nil {
		return nil
	}
	rows, err := d.ShrunkBackups.ListShrunkBackups(ctx, orgID)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, sb := range rows {
		out = append(out, TriggerFiring{
			// Keyed on the source only: a source that keeps shrinking is one
			// incident, not one per run.
			DedupKey: fmt.Sprintf("backup-shrunk:%s:%s", sb.ProjectID, sb.Source),
			Severity: domain.SeverityError,
			Title:    fmt.Sprintf("Backup '%s' shrank", sb.Source),
			Summary: fmt.Sprintf(
				"Latest '%s' backup is %s, against a recent median of %s. A dump that still runs but comes back near-empty is the failure that is only noticed on restore.",
				sb.Source, humanBytes(sb.LatestBytes), humanBytes(sb.MedianBytes)),
			TriggerKind: "backup_shrunk",
			ProjectID:   sb.ProjectID,
		})
	}
	return out
}

// humanBytes renders a size the way an operator reads it in an alert.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 3; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

// ErrorGroupThreshold: for every error group with a user-configured rule
// (alert_threshold + alert_window_minutes), count recent events; if the count
// meets the threshold, fire. The storage layer already filters out resolved,
// muted, and currently-snoozed groups, so this trigger doesn't need to repeat
// those checks.
//
// Dedup is per group_key so the SAME group's repeated firings update one alert
// (fired_count++) instead of spamming. When events stop arriving (or are
// resolved/snoozed/muted in the UI) the alert auto-resolves on the next tick
// via the evaluator's step-3 sweep.
func ErrorGroupThreshold(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.ErrorGroupRules == nil {
		return nil
	}
	groups, err := d.ErrorGroupRules.ListGroupsWithThreshold(ctx, orgID, now)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, g := range groups {
		if g.AlertThreshold == nil || g.AlertWindowMinutes == nil {
			continue
		}
		window := time.Duration(*g.AlertWindowMinutes) * time.Minute
		count, err := d.ErrorGroupRules.CountGroupEventsSince(ctx, orgID, g.ProjectID, g.GroupKey, now.Add(-window))
		if err != nil {
			continue
		}
		if count < int64(*g.AlertThreshold) {
			continue
		}
		out = append(out, TriggerFiring{
			DedupKey:    "error_group_threshold:" + g.GroupKey,
			Severity:    domain.SeverityError,
			Title:       fmt.Sprintf("%s: %d in %dm", g.Title, count, *g.AlertWindowMinutes),
			Summary:     fmt.Sprintf("Error group exceeded its configured threshold: %d events in the last %d minutes (rule: ≥%d in %dm).", count, *g.AlertWindowMinutes, *g.AlertThreshold, *g.AlertWindowMinutes),
			TriggerKind: "error_group_threshold",
			ProjectID:   g.ProjectID,
			RoutingKey:  g.AlertRoutingKeyID,
		})
	}
	return out
}

// ArchiveStalled: an archive that is stalled (domain.ArchiveHealth.Stalled:
// failing with no success for six hours, or six hours behind whatever the
// counters say) pages as a warning; hours pruned unarchived page as an
// error; a health state that cannot be computed pages as unknown rather
// than going quiet. One alert per destination, updated through the dedup key.
func ArchiveStalled(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.ArchiveHealth == nil {
		return nil
	}
	// ListArchiveHealth has a partial-result contract (domain.ArchiveHealthSource):
	// rows may come back non-nil alongside a non-nil err — the destination
	// rows were read fine, only the behind-gauge failed. An open
	// archive_stalled/archive_lost alert must not auto-resolve just because
	// the gauge did; page the unknown state too and keep evaluating rows.
	rows, err := d.ArchiveHealth.ListArchiveHealth(ctx, orgID)
	var out []TriggerFiring
	if err != nil {
		out = append(out, TriggerFiring{
			DedupKey:    fmt.Sprintf("archive_health_unknown:%s", orgID),
			Severity:    domain.SeverityWarning,
			Title:       "Log archive status unknown",
			Summary:     "KissOPS could not compute the archive state: " + err.Error(),
			TriggerKind: "archive_health_unknown",
		})
	}
	for _, h := range rows {
		if h.Stalled(now) {
			summary := fmt.Sprintf("%d consecutive upload failures. Cause: %s", h.ConsecutiveFailures, h.StallCause())
			if h.BehindSince != nil {
				summary = fmt.Sprintf("Nothing archived since %s (%s behind). Cause: %s",
					h.BehindSince.UTC().Format("2006-01-02 15:04 UTC"), h.Behind(now).Truncate(time.Hour), h.StallCause())
			}
			out = append(out, TriggerFiring{
				DedupKey:    fmt.Sprintf("archive_stalled:%s:%s", orgID, h.ProjectID),
				Severity:    domain.SeverityWarning,
				Title:       "Log archive stalled",
				Summary:     summary,
				TriggerKind: "archive_stalled",
				ProjectID:   h.ProjectID,
			})
		}
		if h.LostHours > 0 {
			out = append(out, TriggerFiring{
				DedupKey:    fmt.Sprintf("archive_lost:%s:%s", orgID, h.ProjectID),
				Severity:    domain.SeverityError,
				Title:       "Log hours pruned before they were archived",
				Summary:     fmt.Sprintf("Up to %d hours passed retention plus grace without reaching the bucket and were deleted from the hot store.", h.LostHours),
				TriggerKind: "archive_lost",
				ProjectID:   h.ProjectID,
			})
		}
	}
	return out
}

// ExposedTokenLister backs DSNExposed: the org's active server tokens that a
// browser has presented, and the project name for the title.
type ExposedTokenLister interface {
	ListMisusedIngestTokens(ctx context.Context, orgID domain.OrgID) ([]domain.IngestToken, error)
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
}

// DSNExposed: every active server token a browser has presented is firing
// (token-model spec, D2). Rotation revokes the token, the lister drops it,
// and the evaluator resolves the alert as cleared on the next tick.
func DSNExposed(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.ExposedTokens == nil {
		return nil
	}
	toks, err := d.ExposedTokens.ListMisusedIngestTokens(ctx, orgID)
	if err != nil {
		return nil
	}
	var out []TriggerFiring
	for _, tok := range toks {
		name := string(tok.ProjectID)
		if p, err := d.ExposedTokens.GetProject(ctx, orgID, tok.ProjectID); err == nil && p != nil {
			name = p.Name
		}
		when := ""
		if tok.BrowserMisuseAt != nil {
			when = " at " + tok.BrowserMisuseAt.UTC().Format("2006-01-02 15:04 UTC")
		}
		out = append(out, TriggerFiring{
			DedupKey:    "dsn_exposed:" + string(tok.ID),
			Severity:    domain.SeverityWarning,
			Title:       fmt.Sprintf("Server DSN used from a browser in %s", name),
			Summary:     fmt.Sprintf("The server DSN was presented by a browser from %s%s. It is a server-side secret and is now exposed. Rotate it: project page → Server DSN → Rotate.", tok.BrowserMisuseOrigin, when),
			TriggerKind: "dsn_exposed",
			ProjectID:   tok.ProjectID,
		})
	}
	return out
}

// HostLiveness backs HostOffline: settle redeploys first, then list the head
// hosts that stopped reporting.
type HostLiveness interface {
	SupersedeSilentHosts(ctx context.Context, orgID domain.OrgID, now time.Time) (int, error)
	ListOfflineHosts(ctx context.Context, orgID domain.OrgID, cutoff time.Time) ([]domain.Host, error)
}

// HostOffline: every head host silent for domain.HostOfflineAfter is firing.
//
// Redeploys are settled first, in the same tick: a host whose replacement is
// already reporting is marked replaced and drops out of the list, so a normal
// redeploy never pages. A replacement slower than the threshold opens one
// alert, and the supersede that follows resolves it as cleared.
//
// The dedup key is the hostname when there is one, not the agent id, so a
// late replacement that goes silent in turn continues the same alert rather
// than opening a second one. The alert also clears when the host reports
// again or is forgotten. Severity is critical, like UptimeDown: a silent host
// with no successor is a dead machine.
func HostOffline(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.Hosts == nil {
		return nil
	}
	// A failed supersede is not fatal: the worst case is one extra page for a
	// redeploy, which the next tick resolves.
	_, _ = d.Hosts.SupersedeSilentHosts(ctx, orgID, now)
	hosts, err := d.Hosts.ListOfflineHosts(ctx, orgID, now.Add(-domain.HostOfflineAfter))
	if err != nil {
		return nil
	}
	out := make([]TriggerFiring, 0, len(hosts))
	for _, h := range hosts {
		name := h.Hostname
		if name == "" {
			name = h.AgentID
		}
		out = append(out, TriggerFiring{
			DedupKey:    "host_offline:" + name,
			Severity:    domain.SeverityCritical,
			Title:       fmt.Sprintf("Host %s offline", name),
			Summary:     fmt.Sprintf("Last seen %s UTC (%s ago).", h.LastSeen.UTC().Format("2006-01-02 15:04"), domain.HumanDur(now.Sub(h.LastSeen).Truncate(time.Minute))),
			TriggerKind: "host_offline",
			ProjectID:   h.ProjectID,
		})
	}
	return out
}

// AllTriggers is the list the evaluator iterates each tick.
func AllTriggers() []func(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring {
	return []func(ctx context.Context, d *TriggerDeps, orgID domain.OrgID, now time.Time) []TriggerFiring{
		CronMissed, ErrorSpike, ErrorGroupThreshold, UptimeDown, TLSExpiring, BackupLate,
		BackupShrunk, ArchiveStalled, DSNExposed, HostOffline, MaintenanceStalled,
	}
}
