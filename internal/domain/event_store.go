// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"encoding/json"
	"time"
)

// EventStore composes the per-event-type sub-interfaces. Week 1 only uses
// ErrorStore; LogStore/MetricStore/PingStore/Pruner are declared for
// interface stability but their SQLite impl returns ErrNotImplemented.
type EventStore interface {
	ErrorStore
	LogStore
	MetricStore
	HardwareStore
	PingStore
	TransactionStore
	Pruner
}

type ErrorStore interface {
	// IngestError is idempotent on (org_id, project_id, event_id).
	// Upserts the ErrorGroup row and appends the event in one tx.
	IngestError(ctx context.Context, e *ErrorEvent) error
	GetErrorGroup(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey string) (*ErrorGroup, error)
	// GetGroupByKey finds a group by key among projectIDs (the most recently
	// seen when the key exists in several), or ErrNotFound. Empty projectIDs
	// finds nothing.
	GetGroupByKey(ctx context.Context, orgID OrgID, groupKey string, projectIDs []ProjectID) (*ErrorGroup, error)
	ListErrorGroups(ctx context.Context, q ErrorGroupQuery) ([]ErrorGroup, error)
	ListErrorEvents(ctx context.Context, q ErrorEventQuery) ([]ErrorEvent, error)
	CountErrorsInWindow(ctx context.Context, orgID OrgID, projectID ProjectID, since, until time.Time) (int64, error)
	// CountErrorsInWindowByPlatform is CountErrorsInWindow narrowed to one
	// platform; the error-spike alert uses it to report a browser count.
	CountErrorsInWindowByPlatform(ctx context.Context, orgID OrgID, projectID ProjectID, platform string, since, until time.Time) (int64, error)
	UpdateGroupStatus(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey, status string) error
	// SetGroupAssignee sets or clears the owner. assignee=nil clears.
	SetGroupAssignee(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey string, assignee *UserID) error
	// SetGroupSnooze sets snoozed_until (or clears it when until is nil).
	SetGroupSnooze(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey string, until *time.Time) error
	// SetGroupIssueURL sets or clears (empty string clears) the per-group ticket URL.
	SetGroupIssueURL(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey, url string) error
	// SetGroupAlertRule writes the three rule columns atomically; passing
	// threshold=nil clears all three.
	SetGroupAlertRule(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey string, threshold, windowMinutes *int, routingKeyID *RoutingKeyID) error
	// ListGroupsWithThreshold returns every group in the org that has an active
	// per-group alert rule. Used by the ErrorGroupThreshold trigger to enumerate
	// candidates each tick — count is small (most groups have no rule).
	ListGroupsWithThreshold(ctx context.Context, orgID OrgID, asOf time.Time) ([]ErrorGroup, error)
	// CountGroupEventsSince counts events for a single group with ts >= since.
	// Cheap point-count over the (group_key, ts) index.
	CountGroupEventsSince(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey string, since time.Time) (int64, error)
	// RecordErrorTimeline appends one audit row. Errors here are non-fatal —
	// callers should log but not abort the user-facing action.
	RecordErrorTimeline(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey, kind string, actor, target *UserID, body string, at time.Time) error
	// ListErrorTimeline returns the timeline newest-first.
	ListErrorTimeline(ctx context.Context, orgID OrgID, projectID ProjectID, groupKey string, limit int) ([]ErrorGroupTimelineEntry, error)
	// LastEventBefore returns the most recent event timestamp strictly older
	// than cutoff for each requested (project_id, group_key). Used by the
	// errors handler to derive the RESURFACED badge: if the gap between
	// `cutoff` and the returned timestamp is ≥ quietWindow, the group went
	// silent and came back. The map key is the group_key; missing keys mean
	// "no events older than cutoff" (treat as not-resurfaced).
	LastEventBeforePerGroup(ctx context.Context, orgID OrgID, projectID ProjectID, groupKeys []string, cutoff time.Time) (map[string]time.Time, error)
	// ListProjectReleases returns deploy markers for the project in
	// [since, now]: every distinct non-empty release string seen on
	// error_events, unioned with the rows of the deploys table (POST
	// /v1/deploys). A release in both appears once at the earlier time; a
	// deploy without a release is returned as "deploy", one marker per call.
	// Used by the warroom timeline and endpoint sparkline to render 🚀
	// markers. Returns newest first, capped at limit after the union.
	ListProjectReleases(ctx context.Context, orgID OrgID, projectID ProjectID, since time.Time, limit int) ([]ProjectRelease, error)
	// BucketErrorsForGroups returns per-group event counts bucketed evenly over
	// [since, until), for the sparklines on the Errors list.
	BucketErrorsForGroups(ctx context.Context, orgID OrgID, projectID ProjectID, groupKeys []string, since, until time.Time, buckets int) (map[string][]uint32, error)
}

// ProjectRelease is the (release, first-seen-at) pair derived from
// error_events.release. FirstSeenAt is a proxy: the earliest moment the
// release string appeared in any error in the queried window, or the time a
// deploy was reported through POST /v1/deploys, whichever is earlier.
type ProjectRelease struct {
	Release     string
	FirstSeenAt time.Time
	// Unnamed marks a deploy reported without a release; Release then holds
	// the bare word "deploy" for consumers that print it as is.
	Unnamed bool
}

// --- Stubs declared for future weeks ---

type LogEvent struct {
	OrgID     OrgID
	ProjectID ProjectID
	Category  string // app | access | audit
	Timestamp time.Time
	Level     string
	Source    string
	Raw       []byte
}

// MarshalJSON renders Raw as a string instead of Go's default base64 [byte]
// encoding, so /api/v1/logs and the CLI surface the original text directly.
func (e LogEvent) MarshalJSON() ([]byte, error) {
	type alias struct {
		OrgID     OrgID     `json:"OrgID"`
		ProjectID ProjectID `json:"ProjectID"`
		Category  string    `json:"Category"`
		Timestamp time.Time `json:"Timestamp"`
		Level     string    `json:"Level"`
		Source    string    `json:"Source"`
		Raw       string    `json:"Raw"`
	}
	return json.Marshal(alias{
		OrgID: e.OrgID, ProjectID: e.ProjectID, Category: e.Category,
		Timestamp: e.Timestamp, Level: e.Level, Source: e.Source,
		Raw: string(e.Raw),
	})
}

type LogQuery struct {
	OrgID     OrgID
	ProjectID ProjectID
	Category  string // "" = any
	Since     time.Time
	Until     time.Time
	Search    string
	Level     string
	Limit     int
	Offset    int
}

type ContextQuery struct {
	OrgID     OrgID
	ProjectID ProjectID
	Source    string
	Category  string // "" = any
	Around    time.Time
	Before    int // rows to fetch before Around
	After     int // rows to fetch after Around
}

type LogPartition struct {
	OrgID     OrgID
	ProjectID ProjectID
	Day       time.Time
	RowCount  int64
	ObjectKey string
}

type LogStore interface {
	IngestLogs(ctx context.Context, batch []LogEvent) error
	SearchLogs(ctx context.Context, q LogQuery) ([]LogEvent, error)
	ContextLogs(ctx context.Context, q ContextQuery) ([]LogEvent, error)
	// CountLogsInWindow returns total log row count for the project in the
	// half-open interval [since, until). Used by the warroom Logs tile to
	// derive a logs-per-minute rate.
	CountLogsInWindow(ctx context.Context, orgID OrgID, projectID ProjectID, since, until time.Time) (int64, error)
	ListSealedHotDays(ctx context.Context, orgID OrgID, asOf time.Time) ([]LogPartition, error)
	DropHotPartition(ctx context.Context, p LogPartition) error
}

type SystemMetric struct {
	OrgID     OrgID
	ProjectID ProjectID
	AgentID   string // stable per-host UUID; "" for legacy/test rows
	Host      string // hostname (display only)
	Timestamp time.Time
	CPUPct    float64
	MemPct    float64
	SwapPct   float64
	DiskPct   float64
	InodesPct float64
	LoadAvg1  float64
	LoadAvg5  float64
	LoadAvg15 float64
	NetRxBps  float64
	NetTxBps  float64
	// Containers is empty when the host has no Docker socket. Stored as JSON
	// alongside the row; not used for queries.
	Containers []DockerContainer
}

type MetricPoint struct {
	Timestamp time.Time
	Value     float64
}

type MetricQuery struct {
	OrgID     OrgID
	ProjectID ProjectID
	AgentID   string
	Field     string // "cpu" | "mem" | "swap" | "disk" | "inodes" | "load1" | "load5" | "load15" | "net_rx" | "net_tx"
	Since     time.Time
	Until     time.Time
}

// HostVitalsLatest is one row in the /hosts page table: most recent metrics
// for one agent, joined with hostname.
type HostVitalsLatest struct {
	AgentID    string
	Hostname   string
	Timestamp  time.Time
	CPUPct     float64
	MemPct     float64
	SwapPct    float64
	DiskPct    float64
	InodesPct  float64
	NetRxBps   float64
	NetTxBps   float64
	Containers []DockerContainer // nil if Docker socket absent or empty
}

type MetricStore interface {
	IngestMetrics(ctx context.Context, batch []SystemMetric) error
	QueryMetrics(ctx context.Context, q MetricQuery) ([]MetricPoint, error)
	ListLatestVitals(ctx context.Context, orgID OrgID, projectID ProjectID) ([]HostVitalsLatest, error)
	// ListLatestVitalsForAgents is the same read narrowed to an explicit agent
	// set, so a project can show vitals for hosts linked into it as well as the
	// ones it owns.
	ListLatestVitalsForAgents(ctx context.Context, orgID OrgID, agentIDs []string) ([]HostVitalsLatest, error)
	// QueryHostSamples returns the raw metric rows for a host's agent ids in a
	// window, which the host detail page charts directly. Several ids stitch
	// a host's redeploy lineage into one series.
	QueryHostSamples(ctx context.Context, orgID OrgID, projectID ProjectID, agentIDs []string, since, until time.Time) ([]SystemMetric, error)
}

type PingMonitorID string

type PingMonitor struct {
	ID            PingMonitorID
	OrgID         OrgID
	ProjectID     ProjectID
	Name          string
	Kind          string // "cron" | "uptime"
	Token         string
	ExpectedEvery time.Duration
	GraceWindow   time.Duration
	// URL is the HTTP target for kind="uptime" monitors. Ignored for "cron".
	URL string
	// ExpectedStatus is the HTTP status code that means "up" for uptime probes.
	// Default 200. Anything else (including 3xx) records status=fail.
	ExpectedStatus int
	// TimeoutSeconds is the per-probe HTTP timeout. Default 10, capped at 30.
	TimeoutSeconds int
	// Method is the HTTP method used by uptime probes. Default "GET".
	Method string
	// BodyContains, when set, is a substring the response body must contain
	// for an uptime probe to count as up. Empty means status-code only.
	// A 200 proves the server answered, not that the page works.
	BodyContains string
	CreatedAt    time.Time
	// TLSExpiresAt is the leaf certificate's NotAfter for HTTPS uptime monitors,
	// refreshed on each successful probe. Nil for cron monitors, non-HTTPS URLs,
	// or before the first successful probe.
	TLSExpiresAt *time.Time
	// InMaintenance is set by the prober, not by storage: the monitor's project
	// was inside a declared maintenance window when this pass started, so the
	// resulting sample is excluded from the availability figure. Never
	// persisted on the monitor — it is a property of one probe, not of the
	// monitor.
	InMaintenance bool
	// SLOTarget is an optional availability target as a percentage (99.95 =
	// 99.95%). When set, the UI shows how much error budget is left against it.
	// Nil means no target: the measured figure is still shown, just without a
	// budget. No alert fires on budget exhaustion — a burn-rate pager is a
	// different product.
	SLOTarget *float64
	// Config holds the raw field values for every monitor kind except
	// "uptime", which predates the registry and keeps its own typed columns
	// above. A TCP or DNS monitor's target, say, lives here as cfg["target"].
	Config map[string]string
}

// IsActiveMonitorKind reports whether a monitor kind participates in the
// active probe loop (internal/probes). Cron is the one passive kind: it is
// pinged in from outside via /ping/{token} and never invokes a Kind's Probe.
func IsActiveMonitorKind(kind string) bool { return kind != "cron" }

type PingEvent struct {
	OrgID      OrgID
	MonitorID  PingMonitorID
	Timestamp  time.Time
	Status     string
	DurationMS int64
	SourceIP   string
	// Detail is a short human-readable reason for the status — a timeout, a
	// blocked destination, an unexpected status code, a missing assertion
	// string. Empty on an ok ping.
	Detail string
	// Excluded marks a probe taken inside a declared maintenance window (the
	// project snooze that already holds alert notifications). The status stays
	// true — a failure during a deploy is still a failure in the warroom and to
	// the pager — but the availability fraction ignores the sample. Set when
	// the probe runs, never applied retroactively.
	Excluded bool
}

type PingStore interface {
	RecordPing(ctx context.Context, p *PingEvent) error
	LastPing(ctx context.Context, orgID OrgID, monitorID PingMonitorID) (*PingEvent, error)
	// RecentPings returns a monitor's n newest probe results, newest first.
	// Alerting needs a window, not just the last row: a single failed probe is
	// a blip and must not page anyone, three in a row is an outage.
	RecentPings(ctx context.Context, orgID OrgID, monitorID PingMonitorID, n int) ([]PingEvent, error)
	// UptimeWindowsForOrg returns one summed uptime/latency window per monitor
	// of an org over the inclusive day range, read from the daily rollup — one
	// query for a whole page, never one per monitor. A monitor with no probes
	// in the range is absent from the map: "no data", which is not 100%.
	UptimeWindowsForOrg(ctx context.Context, orgID OrgID, since, until time.Time) (map[PingMonitorID]UptimeWindow, error)
	// UptimeDaysForMonitor returns one entry per calendar day in the inclusive
	// range, oldest first, including days with no probes — the status page's 90
	// cells are positional, so a gap has to stay a gap.
	UptimeDaysForMonitor(ctx context.Context, orgID OrgID, monitorID PingMonitorID, since, until time.Time) ([]UptimeDay, error)
	// RollupPingsBetween recomputes the daily rollup from raw ping_events with
	// absolute values: the backfill-and-repair path, not the write path.
	RollupPingsBetween(ctx context.Context, since, before time.Time) error
	// HasPingRollup reports whether an org has any rollup row, which is how the
	// boot backfill tells "never filled" from "already filled".
	HasPingRollup(ctx context.Context, orgID OrgID) (bool, error)
	// ListPingEventsSince returns ping events for a monitor that occurred at
	// or after `since`, oldest first. Used to power the 24h response-time
	// sparkline on the Monitors page. Implementations cap the result so a
	// misbehaving prober can't bloat the response.
	ListPingEventsSince(ctx context.Context, orgID OrgID, monitorID PingMonitorID, since time.Time) ([]PingEvent, error)
	// ListLatePings returns one org's overdue monitors. It used to scan every
	// monitor on the instance and leave the caller to filter by org in Go —
	// which the CronMissed trigger did, once per org, so an N-org instance ran
	// N full-table scans a tick.
	ListLatePings(ctx context.Context, orgID OrgID, asOf time.Time) ([]PingMonitor, error)
}

type Pruner interface {
	// Prune deletes ONE ORG's rows aged past that org's policy, relative to the
	// caller's `now`. The clock is a parameter rather than time.Now() inside the
	// store so the retention worker owns it and tests can pin it.
	//
	// p.OrgID is the tenant boundary and is required: implementations must scope
	// every DELETE to it and return an error when it is empty. Passing a policy
	// without an org used to mean "apply these day counts to every tenant".
	Prune(ctx context.Context, p RetentionPolicy, now time.Time) (int64, error)
	// Compact runs the instance-wide half of retention — fixed-retention
	// diagnostics tables and storage reclamation — exactly once per pass, after
	// Prune has run for every org. None of it is tenant data.
	Compact(ctx context.Context, now time.Time) (int64, error)
	// DropExpiredPartitions drops whole day partitions that every org's
	// retention has passed. ceilings: partitioned parent → days (0 = never
	// drop that parent). holds: log category → archive floor (a day is
	// dropped only if it ends at or before the floor). Engines without
	// partitions return 0, nil.
	DropExpiredPartitions(ctx context.Context, ceilings map[string]int, holds map[string]time.Time, now time.Time) (int, error)
}

// ProjectHostView is the set of hosts a project can see. Hosts holds the
// owned ones followed by the linked ones; LinkedIDs marks which agent ids came
// in by link rather than ownership, because those are badged differently and
// their vitals live under the owning project.
type ProjectHostView struct {
	Hosts     []Host
	LinkedIDs map[string]bool
}

// Deploy is one POST /v1/deploys call: a deploy of Release (possibly empty)
// reported for a project at DeployedAt.
type Deploy struct {
	ID         string
	OrgID      OrgID
	ProjectID  ProjectID
	Release    string
	DeployedAt time.Time
}
