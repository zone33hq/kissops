// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"
)

type (
	StatusPageID         string
	StatusComponentID    string
	StatusIncidentID     string
	StatusIncidentUpdate struct {
		ID         string
		IncidentID StatusIncidentID
		Timestamp  time.Time
		Status     string
		Body       string
		PostedBy   UserID
	}
)

// Component status enum. The values below are the canonical strings stored in
// status_components.current_status and status_incident_components.impact.
const (
	StatusOperational      = "operational"
	StatusDegraded         = "degraded"
	StatusPartialOutage    = "partial_outage"
	StatusMajorOutage      = "major_outage"
	StatusUnderMaintenance = "under_maintenance"
)

// Incident lifecycle (kind=incident).
const (
	IncidentInvestigating = "investigating"
	IncidentIdentified    = "identified"
	IncidentMonitoring    = "monitoring"
	IncidentResolved      = "resolved"
)

// Maintenance lifecycle (kind=maintenance).
const (
	MaintenanceScheduled  = "scheduled"
	MaintenanceInProgress = "in_progress"
	MaintenanceCompleted  = "completed"
)

const (
	StatusModeAuto   = "auto"
	StatusModeManual = "manual"
)

// PublicTokenBytes is the entropy behind a status page's capability URL. 20
// bytes is 160 bits, rendered as 40 lowercase hex characters — far past any
// point where guessing is the attack, and short enough to paste into Slack.
const PublicTokenBytes = 20

// NewPublicToken mints a status page capability.
//
// crypto/rand, not math/rand: this string is the entire authorisation to read
// the page, so a predictable one is the same as no token at all. The error is
// not returned because crypto/rand.Read on any supported platform fails only in
// situations where the process cannot safely continue — panicking is the honest
// response, and it is what the standard library's own helpers do.
func NewPublicToken() string {
	b := make([]byte, PublicTokenBytes)
	if _, err := rand.Read(b); err != nil {
		panic("domain: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

type StatusPage struct {
	ID        StatusPageID
	OrgID     OrgID
	ProjectID ProjectID
	// Slug is unique within the org, not the install. It is the readable half
	// of the public URL and carries no authority: two orgs may both be "acme".
	Slug string
	// PublicToken is the capability. 20 bytes of crypto/rand as 40 lowercase
	// hex characters, and the whole of the authorisation to view the page —
	// the URL is /status/{slug}-{token}. Treat it as a credential: never log
	// it, and regenerating it breaks every link already shared.
	PublicToken            string
	Name                   string
	Description            string
	PublicEnabled          bool
	BrandLogoURL           string
	BrandColor             string
	CustomDomain           string     // empty until Cut C
	CustomDomainVerifiedAt *time.Time // nil until verified
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

type StatusComponent struct {
	ID StatusComponentID
	// OrgID is denormalised from the owning status page (migration 0035). The
	// child status_* tables reached their org only through a join, which made
	// every tenant check the caller's problem and Postgres RLS impossible.
	OrgID               OrgID
	StatusPageID        StatusPageID
	Name                string
	Description         string
	Position            int
	MonitorID           PingMonitorID // empty string when unlinked (manual-only)
	StatusMode          string        // auto | manual
	CurrentStatus       string        // operational | degraded | partial_outage | major_outage | under_maintenance
	CurrentStatusSource string        // "auto" or a UserID
	CurrentStatusSetAt  time.Time
	CreatedAt           time.Time
}

type StatusIncident struct {
	ID             StatusIncidentID
	OrgID          OrgID
	StatusPageID   StatusPageID
	Title          string
	Kind           string // incident | maintenance
	Status         string
	Impact         string
	StartedAt      time.Time
	ScheduledFor   *time.Time
	ScheduledUntil *time.Time
	ResolvedAt     *time.Time
	CreatedBy      UserID
	CreatedAt      time.Time
}

// LiveSignal is the auto-derived state of a component from its linked monitor.
// It's surfaced alongside the resolved CurrentStatus in the admin UI so an
// operator can see whether a manual override is masking a real problem.
type LiveSignal struct {
	Status   string // one of the Status* constants, or "unknown" if no monitor or no data
	HasData  bool
	LastSeen time.Time
}

// HistoryCell is one cell of a 90-day history bar. For uptime monitors a cell
// represents one calendar day (UTC); for cron monitors it represents one
// expected ping window. Status is "ok" | "fail" | "mixed" | "no_data".
type HistoryCell struct {
	Bucket time.Time
	Status string
	OKs    int
	Fails  int
	// Window is that day's full uptime/latency aggregate, so a caller can show
	// the day's percentage and p95 and sum the cells into a 90-day figure
	// without a second query per day. OKs and Fails are Window's counts as
	// ints, kept because every existing caller and template reads them.
	Window UptimeWindow
}

// StatusStore persists status-page configuration and reads ping_events to
// derive live signals. Implementations live alongside MetaStore in the same
// SQLite DB, so cross-table aggregation is local.
type StatusStore interface {
	// --- Status page CRUD ---
	CreateStatusPage(ctx context.Context, p *StatusPage) error
	UpdateStatusPage(ctx context.Context, p *StatusPage) error
	GetStatusPage(ctx context.Context, orgID OrgID, id StatusPageID) (*StatusPage, error)
	GetStatusPageByProject(ctx context.Context, orgID OrgID, projectID ProjectID) (*StatusPage, error)
	// SlugTakenInOrg reports whether another page in the org holds this slug.
	// Per-org, not install-wide: the slug stopped being a key when the token
	// took over, so asking no longer reveals anything about another tenant.
	SlugTakenInOrg(ctx context.Context, orgID OrgID, slug string, excluding StatusPageID) (bool, error)

	// RegeneratePublicToken mints a fresh capability and returns it. Every URL
	// shared under the old one stops working.
	RegeneratePublicToken(ctx context.Context, orgID OrgID, id StatusPageID) (string, error)

	// GetStatusPageByPublicToken resolves the capability in a public URL.
	// Unscoped by nature: an anonymous visitor has no org until this call
	// names one.
	GetStatusPageByPublicToken(ctx context.Context, token string) (*StatusPage, error)

	// --- Component CRUD ---
	CreateComponent(ctx context.Context, c *StatusComponent) error
	UpdateComponent(ctx context.Context, c *StatusComponent) error
	DeleteComponent(ctx context.Context, orgID OrgID, pageID StatusPageID, id StatusComponentID) error
	ListComponents(ctx context.Context, orgID OrgID, pageID StatusPageID) ([]StatusComponent, error)
	GetComponent(ctx context.Context, orgID OrgID, pageID StatusPageID, id StatusComponentID) (*StatusComponent, error)

	// CountComponentsForMonitor is used by the monitor-delete handler to warn
	// the operator before unlinking.
	CountComponentsForMonitor(ctx context.Context, orgID OrgID, monitorID PingMonitorID) (int, error)

	// --- Live derivation ---
	// LiveSignalForComponent computes the auto signal for one component based
	// on its linked monitor's recent ping_events. Returns Status="unknown" with
	// HasData=false if the component has no monitor linked.
	LiveSignalForComponent(ctx context.Context, c *StatusComponent, asOf time.Time) (LiveSignal, error)

	// HistoryForComponent returns the 90-day history bar for a component. For
	// uptime monitors: one cell per calendar day. For cron monitors: one cell
	// per expected window (ExpectedEvery + GraceWindow). For unlinked
	// components: an empty slice.
	HistoryForComponent(ctx context.Context, c *StatusComponent, monitor *PingMonitor, asOf time.Time) ([]HistoryCell, error)
}
