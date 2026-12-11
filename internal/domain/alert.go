// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

type (
	AlertID               string
	NotificationChannelID string
	RoutingKeyID          string
	EscalationPolicyID    string
)

type AlertSource string

const (
	AlertSourceIngest  AlertSource = "ingest"
	AlertSourceTrigger AlertSource = "trigger"
)

type AlertStatus string

const (
	AlertStatusOpen     AlertStatus = "open"
	AlertStatusAcked    AlertStatus = "acked"
	AlertStatusResolved AlertStatus = "resolved"
)

type AlertSeverity string

const (
	SeverityInfo     AlertSeverity = "info"
	SeverityWarning  AlertSeverity = "warning"
	SeverityError    AlertSeverity = "error"
	SeverityCritical AlertSeverity = "critical"
)

type Alert struct {
	ID             AlertID
	OrgID          OrgID
	ProjectID      ProjectID // may be empty for cross-project ingests
	Source         AlertSource
	TriggerKind    string // "" when Source == "ingest"
	Severity       AlertSeverity
	Title          string
	Summary        string
	DedupKey       string
	Payload        []byte // raw JSON
	Status         AlertStatus
	FiredCount     int64
	OpenedAt       time.Time
	LastFiredAt    time.Time
	AckedAt        *time.Time
	AckedBy        *UserID
	ResolvedAt     *time.Time
	LastNotifiedAt *time.Time // DEPRECATED — set by Phase A escalator; replaced by
	// LastStageFiredAt + StageCursor in Phase B (Task 11).
	// Kept in schema for safety; removed in Phase C cleanup.
	StageCursor      int        // index of the NEXT stage to fire (0-based)
	LastStageFiredAt *time.Time // timestamp the current StageCursor stage was fired
	ResolvedReason   string     // "manual" | "cleared" | "stale" | "external"
	// PolicyID is resolved at open time (routing_key → project → org default) and
	// baked in so the escalator can read it directly without re-resolving each tick.
	// Always set on new alerts; may be empty on pre-extension rows (escalator falls
	// back to org default when empty).
	PolicyID EscalationPolicyID

	// AssignedTo is the responder who owns this alert. Distinct from AckedBy:
	// assignee = "who's on it", acker = "who pressed the button" (often the
	// same person, but escalation could surface different values).
	AssignedTo *UserID
	// IncidentLink is a free-form URL the responder pastes once triage starts —
	// typically a JIRA ticket or doc URL. Empty when unset.
	IncidentLink string

	// MonitorID is set when this alert was opened by a monitor-source trigger
	// (uptime_down / cron_missed). Nil for ingest-source alerts and other
	// trigger kinds. Lets the Monitors page join back to display an "alert
	// open" pill on the originating monitor row.
	MonitorID *PingMonitorID
}

// AlertTimelineKind enumerates the entry kinds in alert_timeline.
const (
	TimelineKindFired       = "fired"
	TimelineKindAcked       = "acked"
	TimelineKindResolved    = "resolved"
	TimelineKindAssigned    = "assigned"
	TimelineKindUnassigned  = "unassigned"
	TimelineKindCommented   = "commented"
	TimelineKindLinkSet     = "link_set"
	TimelineKindLinkCleared = "link_cleared"
	// Written by the escalator, one per target per stage. Body is
	// "stage N · kind · name" plus a fixed reason on failure; it never holds
	// an address, a phone number, a URL or raw error text.
	TimelineKindNotified     = "notified"
	TimelineKindNotifyFailed = "notify_failed"
	TimelineKindStageSkipped = "stage_skipped"
)

// AlertTimelineEntry is one row from alert_timeline. System events (e.g. 'fired',
// 'notified') have ActorID == nil. Assignment events carry TargetID, and so do
// notifications sent to a named or on-call user. Comments carry Body.
type AlertTimelineEntry struct {
	ID        string
	AlertID   AlertID
	OrgID     OrgID
	Kind      string
	ActorID   *UserID
	TargetID  *UserID
	Body      string
	CreatedAt time.Time
}

type NotificationKind string

const (
	NotifyEmail   NotificationKind = "email"
	NotifyWebhook NotificationKind = "webhook"
	NotifySMS     NotificationKind = "sms"   // managed via OVH SMS Gateway
	NotifyVoice   NotificationKind = "voice" // managed via 46elks Calls API
)

type NotificationChannel struct {
	ID    NotificationChannelID
	OrgID OrgID
	Name  string
	Kind  NotificationKind
	// Config holds kind-specific settings as flat strings (JSON-encoded into
	// config_json on disk). Per-kind keys:
	//   email:    {"to_address"}
	//   webhook:  {"preset_id","method","url_template","headers_json","body_template"}
	//   sms:      {"phone"}   // managed channel — telco creds live in env
	//   voice:    {"phone"}   // managed channel — telco creds live in env
	Config     map[string]string
	CreatedAt  time.Time
	DisabledAt *time.Time
}

type RoutingKey struct {
	ID        RoutingKeyID
	OrgID     OrgID
	ProjectID ProjectID
	Name      string
	Token     string
	CreatedAt time.Time
	RevokedAt *time.Time
	// PolicyID overrides the project-level escalation policy for alerts ingested
	// via this key. Nil means "fall through to project default".
	PolicyID *EscalationPolicyID
}

// EscalationStage is one rung of an escalation policy ladder. Stages are
// ordered; the escalator fires stage[i] at opened_at + stage[i].DelaySeconds
// when the alert is still open/unacked at that threshold. Delays are measured
// from opened_at (NOT chained from the previous stage's fire time) so they
// survive restarts trivially.
//
// Three target types fan out at dispatch time:
//   - ChannelIDs:    org-level notification channels (email/webhook/slack)
//   - UserIDs:       static users (resolved to their account email)
//   - OnCallTargets: dynamic users — resolves to "whoever is on duty for
//     rotation X at offset Y right now", honouring active
//     overrides for offset 0. Resolved at fire time, so
//     editing the rotation roster is picked up immediately
//     by the next escalation.
type EscalationStage struct {
	DelaySeconds  int                     `json:"delay_seconds"`
	ChannelIDs    []NotificationChannelID `json:"channel_ids"`
	UserIDs       []UserID                `json:"user_ids"`
	OnCallTargets []OnCallTarget          `json:"on_call_targets,omitempty"`
	// MinSeverity gates the stage: only alerts with severity >= MinSeverity
	// will fire the stage's channels/users/on-call targets. The cursor still
	// advances on skip so a stage doesn't replay forever. Empty/zero is
	// treated as SeverityWarning by EffectiveMinSeverity (back-compat: old
	// policies that didn't set this fire for everything warning and above,
	// which matches the pre-gate "fire on every alert" behaviour because
	// triggers don't open Info alerts today).
	MinSeverity AlertSeverity `json:"min_severity,omitempty"`
}

// EffectiveMinSeverity returns the stage's MinSeverity if set, else the
// back-compat default SeverityWarning. Centralises the default so callers
// (escalator gate, policy editor template) never need to special-case empty.
func (s EscalationStage) EffectiveMinSeverity() AlertSeverity {
	if s.MinSeverity == "" {
		return SeverityWarning
	}
	return s.MinSeverity
}

// SeverityRank maps a severity to an ordinal so MinSeverity gates can be
// evaluated with a single integer compare. Unknown values map to 0 (below
// everything), which makes the gate skip unknown-severity alerts at any
// non-empty MinSeverity — fail-closed against bad data.
func SeverityRank(s AlertSeverity) int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityWarning:
		return 2
	case SeverityError:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}

type EscalationPolicy struct {
	ID        EscalationPolicyID
	OrgID     OrgID
	Name      string
	IsDefault bool
	Stages    []EscalationStage
	CreatedAt time.Time
}

// OpenAlertResult tells the caller whether OpenAlert created a fresh row or
// updated an existing one (the dedup case).
type OpenAlertResult struct {
	Alert  *Alert
	Opened bool // true = newly created; false = existing row was bumped
}
