// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"fmt"
	"strings"
)

// RetentionClass says how a table's rows go away, if they ever do.
// /usage shows it per table so an
// operator can tell what grows forever from what rotates.
type RetentionClass string

const (
	// RetentionRotated: deleted after the org's retention for it
	// (Settings → Retention).
	RetentionRotated RetentionClass = "rotated"
	// RetentionRolledUp: an aggregate kept longer than the raw rows it sums,
	// on a fixed or per-org window.
	RetentionRolledUp RetentionClass = "rolled_up"
	// RetentionSelfTrimming: removed when it expires or is replaced.
	RetentionSelfTrimming RetentionClass = "self_trimming"
	// RetentionKeptForever: history, kept by design. Small rows.
	RetentionKeptForever RetentionClass = "kept_forever"
	// RetentionConfig: what you set up; kept until you delete it.
	RetentionConfig RetentionClass = "config"
)

// TableRetention is one table's entry in RetentionCatalog.
type TableRetention struct {
	Table string
	Class RetentionClass
	// What is kept and how, in a few words; for rotated and rolled-up tables
	// the days come from Kept.
	Note string
	// Kept renders the retention for an org's policy, e.g. "14 days". Nil
	// for classes whose rule is in Note.
	Kept func(RetentionPolicy) string
}

func days(n int) string {
	switch {
	case n <= 0:
		return "forever"
	case n == 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

func fixed(s string) func(RetentionPolicy) string { return func(RetentionPolicy) string { return s } }

// RetentionCatalog covers every table of both engines; a test lists the live
// schemas and fails on a table missing here, so a new migration cannot add an
// unclassified table. Postgres day partitions are listed under their parent.
var RetentionCatalog = []TableRetention{
	// Rotated: the org's retention settings.
	{Table: "error_events", Class: RetentionRotated, Note: "error events (groups are kept)", Kept: func(p RetentionPolicy) string { return days(p.ErrorsDays) }},
	{Table: "logs", Class: RetentionRotated, Note: "log lines, per category", Kept: func(p RetentionPolicy) string {
		return strings.Join([]string{"app " + days(p.AppLogDays), "access " + days(p.AccessLogDays), "audit " + days(p.AuditLogDays)}, " · ")
	}},
	{Table: "system_metrics", Class: RetentionRotated, Note: "host vitals", Kept: func(p RetentionPolicy) string { return days(p.MetricsDays) }},
	{Table: "hardware_checks", Class: RetentionRotated, Note: "RAID / ZFS checks", Kept: func(p RetentionPolicy) string { return days(p.MetricsDays) }},
	{Table: "ping_events", Class: RetentionRotated, Note: "raw uptime and cron pings", Kept: func(p RetentionPolicy) string { return days(p.PingsDays) }},
	{Table: "transaction_events", Class: RetentionRotated, Note: "raw request timings", Kept: func(p RetentionPolicy) string { return days(p.TransactionsRawDays) }},
	{Table: "agent_audit", Class: RetentionRotated, Note: "AI agent API calls", Kept: func(p RetentionPolicy) string { return days(p.AgentAuditRetentionDays()) }},

	// Rolled up: aggregates outliving their raw rows.
	{Table: "transaction_rollup_hourly", Class: RetentionRolledUp, Note: "hourly endpoint timings", Kept: func(p RetentionPolicy) string { return days(p.TransactionsRollupDays) }},
	{Table: "ping_rollup_daily", Class: RetentionRolledUp, Note: "daily uptime, for the SLA figures", Kept: func(p RetentionPolicy) string { return days(p.PingRollupDays) }},
	{Table: "route_timings_hourly", Class: RetentionRolledUp, Note: "page render times (this page)", Kept: fixed("90 days")},
	{Table: "storage_profile_runs", Class: RetentionRolledUp, Note: "storage measurements (this page)", Kept: fixed("90 days")},
	{Table: "storage_profile_tables", Class: RetentionRolledUp, Note: "storage measurements, per table", Kept: fixed("90 days")},

	// Self-trimming: gone when expired or replaced.
	{Table: "sessions", Class: RetentionSelfTrimming, Note: "deleted when the login expires"},
	{Table: "magic_links", Class: RetentionSelfTrimming, Note: "deleted a day after they expire"},
	{Table: "invitations", Class: RetentionSelfTrimming, Note: "unaccepted ones deleted 30 days after they expire"},
	{Table: "instance_events", Class: RetentionSelfTrimming, Note: "newest 200, at most 30 days"},
	{Table: "backup_inventory", Class: RetentionSelfTrimming, Note: "replaced by each new listing"},
	{Table: "archive_lease", Class: RetentionSelfTrimming, Note: "one lease per archive writer"},

	// Kept forever: history, small rows.
	{Table: "alerts", Class: RetentionKeptForever, Note: "alert history"},
	{Table: "alert_timeline", Class: RetentionKeptForever, Note: "who acked and resolved what, when"},
	{Table: "error_groups", Class: RetentionKeptForever, Note: "one row per distinct error"},
	{Table: "error_group_timeline", Class: RetentionKeptForever, Note: "status changes of error groups"},
	{Table: "backup_reports", Class: RetentionKeptForever, Note: "hash-chained: deleting a report would break the chain"},
	{Table: "deploys", Class: RetentionKeptForever, Note: "deploy markers"},
	{Table: "log_archive_objects", Class: RetentionKeptForever, Note: "the archive's manifest: one row per archived hour"},
	{Table: "status_incidents", Class: RetentionKeptForever, Note: "status page history"},
	{Table: "status_incident_updates", Class: RetentionKeptForever, Note: "status page history"},
	{Table: "status_incident_components", Class: RetentionKeptForever, Note: "status page history"},

	// Configuration: kept until deleted.
	{Table: "orgs", Class: RetentionConfig}, {Table: "users", Class: RetentionConfig},
	{Table: "memberships", Class: RetentionConfig}, {Table: "membership_projects", Class: RetentionConfig},
	{Table: "projects", Class: RetentionConfig}, {Table: "ingest_tokens", Class: RetentionConfig},
	{Table: "api_keys", Class: RetentionConfig}, {Table: "agent_keys", Class: RetentionConfig},
	{Table: "routing_keys", Class: RetentionConfig}, {Table: "notification_channels", Class: RetentionConfig},
	{Table: "escalation_policies", Class: RetentionConfig}, {Table: "rotations", Class: RetentionConfig},
	{Table: "rotation_overrides", Class: RetentionConfig}, {Table: "ping_monitors", Class: RetentionConfig},
	{Table: "backup_schedules", Class: RetentionConfig}, {Table: "hosts", Class: RetentionConfig},
	{Table: "host_project_links", Class: RetentionConfig}, {Table: "status_pages", Class: RetentionConfig},
	{Table: "status_components", Class: RetentionConfig}, {Table: "archive_destinations", Class: RetentionConfig},
	{Table: "org_privacy_secrets", Class: RetentionConfig}, {Table: "retention_policies", Class: RetentionConfig},
	{Table: "schema_migrations", Class: RetentionConfig},
}

// RetentionForTable returns table's catalog entry.
func RetentionForTable(table string) (TableRetention, bool) {
	for _, r := range RetentionCatalog {
		if r.Table == table {
			return r, true
		}
	}
	return TableRetention{}, false
}
