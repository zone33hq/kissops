// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"time"
)

// MetaStore persists user-facing configuration. Backed by SQLite (self-hosted)
// or Postgres (SaaS). Transactional and consistent. Week 1 implements only the
// methods needed for the Errors slice. Methods added in later weeks (alerting,
// invitations, SSO, etc.) will extend this interface.
type MetaStore interface {
	CreateOrg(ctx context.Context, o *Org) error
	GetOrg(ctx context.Context, id OrgID) (*Org, error)
	// ListOrgsForUser returns every org userID belongs to, joined to the
	// org's name, ordered by JoinedAt then Name — the one order the
	// switcher, /api/v1/auth/me and the session-middleware fallback share.
	ListOrgsForUser(ctx context.Context, userID UserID) ([]OrgMembership, error)
	// CountOrgsOwned returns how many orgs userID owns (role owner), any
	// membership source — O9's 10-owned ceiling.
	CountOrgsOwned(ctx context.Context, userID UserID) (int, error)
	// CountOrgsCreatedSince returns how many orgs userID created
	// (MembershipSourceCreated) with JoinedAt at or after since — O9's
	// 3-per-24h throttle.
	CountOrgsCreatedSince(ctx context.Context, userID UserID, since time.Time) (int, error)
	// CreateOrgWithOwner creates org, an owner membership for ownerID
	// (MembershipSourceCreated), and the org's retention policy. On any
	// failure after the org is created, the org is removed so nothing is
	// left half-created.
	CreateOrgWithOwner(ctx context.Context, o *Org, ownerID UserID, rp *RetentionPolicy) error

	CreateUser(ctx context.Context, u *User) error
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, id UserID) (*User, error)
	// UpdateUserEmail renames a user. Sessions remain valid; subsequent
	// logins must use the new address. Returns ErrAlreadyExists if the
	// target email is already taken, ErrNotFound if the user_id doesn't exist.
	UpdateUserEmail(ctx context.Context, id UserID, newEmail string) error
	// UpdateUserPasswordHash replaces a user's bcrypt hash. The hash is
	// stored verbatim — callers must bcrypt the plaintext before invoking.
	// Returns ErrNotFound if the user_id doesn't exist.
	UpdateUserPasswordHash(ctx context.Context, id UserID, hash []byte) error
	CreateSession(ctx context.Context, s *Session) error
	LookupSession(ctx context.Context, token string) (*Session, error)
	RevokeSession(ctx context.Context, token string) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)

	AddMembership(ctx context.Context, m *Membership) error
	ListMembershipsForUser(ctx context.Context, userID UserID) ([]Membership, error)
	ListMembershipsForOrg(ctx context.Context, orgID OrgID) ([]Membership, error)
	RemoveMembership(ctx context.Context, orgID OrgID, userID UserID) error

	// --- Per-project member scope ---
	// A member with no scope rows sees every project in the org; a member with
	// rows sees exactly those. Owners and admins are never scoped.
	GetMemberProjectScope(ctx context.Context, orgID OrgID, userID UserID) ([]ProjectID, error)
	SetMemberProjectScope(ctx context.Context, orgID OrgID, userID UserID, projectIDs []ProjectID) error

	// --- Invitations ---
	CreateInvitation(ctx context.Context, i *Invitation) error
	GetInvitation(ctx context.Context, orgID OrgID, id InvitationID) (*Invitation, error)
	LookupInvitationByToken(ctx context.Context, token string) (*Invitation, error)
	ListPendingInvitations(ctx context.Context, orgID OrgID) ([]Invitation, error)
	AcceptInvitation(ctx context.Context, token string, userID UserID, at time.Time) error
	RevokeInvitation(ctx context.Context, orgID OrgID, id InvitationID, at time.Time) error

	// --- Magic links ---
	CreateMagicLink(ctx context.Context, m *MagicLink) error
	ConsumeMagicLink(ctx context.Context, token string, at time.Time) (*MagicLink, error)

	CreateProject(ctx context.Context, p *Project) error
	GetProject(ctx context.Context, orgID OrgID, id ProjectID) (*Project, error)
	ListProjects(ctx context.Context, orgID OrgID) ([]Project, error)
	// ListSnoozedProjects returns the projects inside a declared maintenance
	// window right now. The prober reads it once per tick to mark the samples
	// the availability figure must ignore.
	ListSnoozedProjects(ctx context.Context, orgID OrgID, now time.Time) ([]ProjectID, error)
	// SnoozeProject sets projects.snoozed_until. A zero time clears it.
	SnoozeProject(ctx context.Context, orgID OrgID, id ProjectID, until time.Time) error
	// ExtendProjectSnooze moves snoozed_until to until only if that is later
	// than the current value; it never shortens a snooze.
	ExtendProjectSnooze(ctx context.Context, orgID OrgID, projectID ProjectID, until time.Time) error
	// RecordDeploy stores one deploy marker, filling d.ID when empty.
	RecordDeploy(ctx context.Context, d *Deploy) error

	CreateIngestToken(ctx context.Context, t *IngestToken) error
	LookupIngestToken(ctx context.Context, token string) (*IngestToken, error)
	ListIngestTokens(ctx context.Context, orgID OrgID, projectID ProjectID) ([]IngestToken, error)
	RevokeIngestToken(ctx context.Context, orgID OrgID, id IngestTokenID) error
	UpdateIngestTokenOrigins(ctx context.Context, orgID OrgID, id IngestTokenID, origins string) error
	RecordBrowserMisuse(ctx context.Context, orgID OrgID, id IngestTokenID, origin string, at time.Time) error
	ListMisusedIngestTokens(ctx context.Context, orgID OrgID) ([]IngestToken, error)

	// --- API keys (machine-to-machine management auth) ---
	CreateAPIKey(ctx context.Context, k *APIKey) error
	// LookupAPIKeyByHash returns a non-revoked key by its hex SHA-256 hash, or
	// ErrNotFound. Used by the bearer-auth middleware on every /api/v1 request.
	LookupAPIKeyByHash(ctx context.Context, hash string) (*APIKey, error)
	ListAPIKeys(ctx context.Context, orgID OrgID) ([]APIKey, error)
	RevokeAPIKey(ctx context.Context, orgID OrgID, id APIKeyID, at time.Time) error
	// TouchAPIKey stamps last_used_at. Best-effort; callers ignore the error.
	TouchAPIKey(ctx context.Context, orgID OrgID, id APIKeyID, at time.Time) error

	GetRetentionPolicy(ctx context.Context, orgID OrgID) (*RetentionPolicy, error)
	UpsertRetentionPolicy(ctx context.Context, p *RetentionPolicy) error

	// AccessDropStatic returns true if static-asset access log lines should be
	// silently dropped before persistence for the given project.
	AccessDropStatic(ctx context.Context, orgID OrgID, id ProjectID) (bool, error)

	// ListOrgIDs returns all organisation IDs in the store, used by the
	// retention pruner to iterate across orgs.
	ListOrgIDs(ctx context.Context) ([]OrgID, error)

	// --- Diagnostics (instance-wide, not tenant data) ---
	//
	// These are declared here because they are part of the contract a backend
	// has to satisfy — the profiling worker and the /usage page call them
	// through the same store. They are deliberately org-less: route timings are
	// keyed on (org, route) but flushed as one cross-org batch, and a storage
	// profile describes the database file, not a tenant. Under RLS they run on
	// the privileged pool.
	UpsertRouteTimings(ctx context.Context, rows []RouteTimingRow) error
	ListRouteTimings(ctx context.Context, orgID OrgID, since, until time.Time) ([]RouteTimingRow, error)
	PruneRouteTimings(ctx context.Context, before time.Time) (int64, error)
	InsertStorageProfile(ctx context.Context, p *StorageProfile) error
	LatestStorageProfile(ctx context.Context) (*StorageProfile, error)
	PruneStorageProfiles(ctx context.Context, before time.Time) (int64, error)
	// RecordInstanceEvents writes a batch of the server's own warnings and
	// errors in one transaction, coalescing repeats of the same site and
	// message within InstanceEventsCoalesce and trimming the table to
	// InstanceEventsKeep rows / InstanceEventsMaxAge.
	RecordInstanceEvents(ctx context.Context, evs []InstanceEvent, now time.Time) error
	// ListInstanceEvents returns the instance error log, newest LastAt first.
	// level "" means every level; otherwise an exact match.
	ListInstanceEvents(ctx context.Context, now time.Time, level string) ([]InstanceEvent, error)
	// CountInstanceErrorsSince counts ERROR-level rows with LastAt after
	// since, within the retention window.
	CountInstanceErrorsSince(ctx context.Context, since, now time.Time) (int, error)

	// --- Hosts (system vitals agent installations) ---
	// UpsertHostSeen inserts a host on first sight and bumps last_seen on
	// every subsequent metrics batch. Hostname is updated if it changed.
	// Returns whether the row was created (true) or updated (false).
	UpsertHostSeen(ctx context.Context, orgID OrgID, projectID ProjectID, agentID, hostname string, at time.Time) (created bool, err error)
	// UpsertHostInventory applies a HostInventory payload to the hosts row,
	// creating it if missing. AgentID is the join key.
	UpsertHostInventory(ctx context.Context, inv *HostInventory) error
	GetHost(ctx context.Context, orgID OrgID, projectID ProjectID, agentID string) (*Host, error)
	ListHosts(ctx context.Context, orgID OrgID, projectID ProjectID) ([]Host, error)
	// ListProjectHosts returns owned + linked hosts in one call. Prefer it over
	// merging ListHosts and ListLinkedHostsForProject at the call site: doing
	// that by hand is how the weekly digest ended up reporting "No hosts
	// reporting" for a project whose host was linked rather than owned.
	ListProjectHosts(ctx context.Context, orgID OrgID, projectID ProjectID) (ProjectHostView, error)
	// LinkHostToProject grants an additional project read-access to a host's
	// telemetry. Idempotent. The host's owning project_id (in hosts) remains
	// authoritative for alert evaluation.
	LinkHostToProject(ctx context.Context, orgID OrgID, agentID string, projectID ProjectID) error
	UnlinkHostFromProject(ctx context.Context, orgID OrgID, agentID string, projectID ProjectID) error
	// ListLinkedHostsForProject returns hosts linked into the project but not
	// owned by it.
	ListLinkedHostsForProject(ctx context.Context, orgID OrgID, projectID ProjectID) ([]Host, error)
	ListProjectLinksForHost(ctx context.Context, orgID OrgID, agentID string) ([]ProjectID, error)
	// SupersedeSilentHosts marks each silent host as replaced by the newest
	// live host of the same hostname in the same project, and copies its
	// project links to the successor. Returns how many hosts it replaced.
	SupersedeSilentHosts(ctx context.Context, orgID OrgID, now time.Time) (int, error)
	// ListOfflineHosts returns the org's head hosts (not replaced) whose
	// last_seen is before cutoff.
	ListOfflineHosts(ctx context.Context, orgID OrgID, cutoff time.Time) ([]Host, error)
	// HostLineage returns agentID and every host it replaced, directly or
	// transitively, oldest first, capped at the 50 newest instances.
	HostLineage(ctx context.Context, orgID OrgID, projectID ProjectID, agentID string) ([]HostInstance, error)
	// ForgetHost deletes a host, its lineage predecessors and their project
	// links. Metric rows are left to retention. ErrNotFound when absent.
	ForgetHost(ctx context.Context, orgID OrgID, projectID ProjectID, agentID string) error

	// --- Ping monitors ---
	UpsertPingMonitor(ctx context.Context, m *PingMonitor) error
	GetPingMonitor(ctx context.Context, orgID OrgID, id PingMonitorID) (*PingMonitor, error)
	ListPingMonitors(ctx context.Context, orgID OrgID) ([]PingMonitor, error)
	ListPingMonitorsForProject(ctx context.Context, orgID OrgID, projectID ProjectID) ([]PingMonitor, error)
	// ListActiveMonitors returns every monitor whose kind is actively probed
	// (IsActiveMonitorKind: everything but cron) — uptime, tcp, dns and any
	// later kind alike. Named for what it lists, not for the one kind ("uptime")
	// it used to be scoped to: UptimeDown and TLSExpiring both read it, and a
	// tcp or dns monitor that never appeared here never opened an alert.
	ListActiveMonitors(ctx context.Context, orgID OrgID) ([]PingMonitor, error)
	DeletePingMonitor(ctx context.Context, orgID OrgID, id PingMonitorID) error
	LookupPingMonitorByToken(ctx context.Context, token string) (*PingMonitor, error)
	// UpdateMonitorTLSExpiry refreshes the TLS NotAfter for one monitor. Pass nil
	// to clear (non-HTTPS URL or handshake failure). Silently no-ops for unknown IDs.
	UpdateMonitorTLSExpiry(ctx context.Context, orgID OrgID, id PingMonitorID, expiry *time.Time) error

	// --- Alerts ---
	// OpenAlert opens a new alert, or — if an OPEN/ACKED alert already exists
	// with the same (org_id, project_id, dedup_key) — increments fired_count and
	// updates last_fired_at on the existing row. A dedup key belongs to its
	// project: an alert with no project dedups against project-less alerts
	// only. Implementations rely on the partial UNIQUE index over open+acked
	// rows.
	OpenAlert(ctx context.Context, a *Alert) (*OpenAlertResult, error)
	GetAlert(ctx context.Context, orgID OrgID, id AlertID) (*Alert, error)
	ListOpenAlerts(ctx context.Context, orgID OrgID) ([]Alert, error)
	// ListAlerts returns alerts filtered by status and, optionally, age.
	// sinceDays == 0 means no age filter (saas_pro). sinceDays > 0 restricts
	// to alerts with last_fired_at within the window (saas_starter list view).
	ListAlerts(ctx context.Context, orgID OrgID, statusFilter string, sinceDays, limit int) ([]Alert, error)
	// ListAlertsForProject is the project-scoped variant; used when the top-nav
	// has selected a specific project so the Alerts page hides org-wide noise.
	ListAlertsForProject(ctx context.Context, orgID OrgID, projectID ProjectID, statusFilter string, sinceDays, limit int) ([]Alert, error)
	// LookupOpenAlertByDedup returns the open or acked alert of projectID (""
	// for an alert with no project) with dedupKey, or ErrNotFound.
	LookupOpenAlertByDedup(ctx context.Context, orgID OrgID, projectID ProjectID, dedupKey string) (*Alert, error)
	// ListOpenAlertsForMonitors returns the most-recent open alert per
	// monitor in `ids`, keyed by MonitorID. Used by the Monitors page to
	// surface an "alert open" pill on rows whose underlying probe is paging.
	// Resolved alerts are filtered out; monitors with no open alert are
	// absent from the returned map.
	ListOpenAlertsForMonitors(ctx context.Context, orgID OrgID, ids []PingMonitorID) (map[PingMonitorID]Alert, error)
	// AckAlert transitions an open alert to acked. Returns
	// ErrAlertAlreadyTransitioned if the row is no longer in status='open'
	// (another responder beat us, or it was already resolved).
	AckAlert(ctx context.Context, orgID OrgID, id AlertID, by UserID, at time.Time) error
	// ResolveAlert transitions an open|acked alert to resolved. Returns
	// ErrAlertAlreadyTransitioned if the row is already resolved. by may be
	// nil for system-driven resolves (external clear, retention sweep, etc.).
	ResolveAlert(ctx context.Context, orgID OrgID, id AlertID, by *UserID, at time.Time, reason string) error
	// ResolveAlertByDedupKey resolves the open or acked alert of projectID (""
	// for an alert with no project) with dedupKey, if there is one.
	ResolveAlertByDedupKey(ctx context.Context, orgID OrgID, projectID ProjectID, dedupKey string, at time.Time, reason string) error
	MarkAlertNotified(ctx context.Context, orgID OrgID, id AlertID, at time.Time) error
	// AdvanceEscalationCursor increments stage_cursor and stamps
	// last_stage_fired_at. Called by the escalator after dispatching a stage.
	AdvanceEscalationCursor(ctx context.Context, orgID OrgID, alertID AlertID, at time.Time) error
	// AssignAlert sets (or, when userID is nil, clears) alerts.assigned_to.
	// Org isolation: callers must verify the target user belongs to orgID
	// before invoking — use IsOrgMember.
	AssignAlert(ctx context.Context, orgID OrgID, id AlertID, userID *UserID) error
	// SetAlertLink stores or clears the per-alert incident link URL.
	SetAlertLink(ctx context.Context, orgID OrgID, id AlertID, link string) error
	// RecordTimeline appends an entry to alert_timeline. Never called from the
	// dedup-bump path: 'fired' is emitted exactly once per alert lifetime.
	RecordTimeline(ctx context.Context, alertID AlertID, orgID OrgID, kind string, actor, target *UserID, body string, at time.Time) error
	// ListAlertTimeline returns timeline entries ordered newest-first. If
	// kinds is non-empty, results are restricted to those entry kinds (used
	// by saas_starter to hide commented/assigned/link entries).
	ListAlertTimeline(ctx context.Context, orgID OrgID, alertID AlertID, kinds []string) ([]AlertTimelineEntry, error)
	// ListAlertsOpenedSince returns still-open alerts opened at or after
	// since, newest first. Backs the desktop-popup feed ("all").
	ListAlertsOpenedSince(ctx context.Context, orgID OrgID, since time.Time, limit int) ([]Alert, error)
	// ListTimelineForUserSince returns timeline entries targeting userID, of
	// the given kinds, created at or after since, newest first. Backs the
	// desktop-popup feed ("mine"). Empty kinds returns nothing.
	ListTimelineForUserSince(ctx context.Context, orgID OrgID, userID UserID, kinds []string, since time.Time, limit int) ([]AlertTimelineEntry, error)
	// BulkUpdateStatus transitions multiple alerts from one of fromStates to
	// toState in a single transaction. Returns only the IDs that actually
	// transitioned (others were already past the from-state). The actor
	// argument is recorded as acked_by/resolved-context as appropriate.
	BulkUpdateStatus(ctx context.Context, orgID OrgID, ids []AlertID, fromStates []string, toState string, actor UserID, at time.Time, reason string) ([]AlertID, error)
	// BulkAssign sets assigned_to for many alerts at once. Caller must have
	// already verified the target user belongs to orgID.
	BulkAssign(ctx context.Context, orgID OrgID, ids []AlertID, userID *UserID) ([]AlertID, error)
	// IsOrgMember reports whether userID has a membership row in orgID.
	IsOrgMember(ctx context.Context, orgID OrgID, userID UserID) (bool, error)

	// --- Notification channels ---
	CreateNotificationChannel(ctx context.Context, c *NotificationChannel) error
	GetNotificationChannel(ctx context.Context, orgID OrgID, id NotificationChannelID) (*NotificationChannel, error)
	ListNotificationChannels(ctx context.Context, orgID OrgID) ([]NotificationChannel, error)
	DeleteNotificationChannel(ctx context.Context, orgID OrgID, id NotificationChannelID) error

	// --- Routing keys ---
	CreateRoutingKey(ctx context.Context, k *RoutingKey) error
	LookupRoutingKey(ctx context.Context, token string) (*RoutingKey, error)
	ListRoutingKeys(ctx context.Context, orgID OrgID, projectID ProjectID) ([]RoutingKey, error)
	RevokeRoutingKey(ctx context.Context, orgID OrgID, id RoutingKeyID, at time.Time) error
	// UpdateRoutingKeyPolicy sets (or clears when policyID is nil) the
	// routing-key-level escalation policy override. Org isolation is enforced
	// internally.
	UpdateRoutingKeyPolicy(ctx context.Context, orgID OrgID, id RoutingKeyID, policyID *EscalationPolicyID) error

	// --- Escalation policies ---
	UpsertEscalationPolicy(ctx context.Context, p *EscalationPolicy) error
	GetDefaultEscalationPolicy(ctx context.Context, orgID OrgID) (*EscalationPolicy, error)
	GetEscalationPolicy(ctx context.Context, orgID OrgID, id EscalationPolicyID) (*EscalationPolicy, error)
	ListEscalationPolicies(ctx context.Context, orgID OrgID) ([]EscalationPolicy, error)
	DeleteEscalationPolicy(ctx context.Context, orgID OrgID, id EscalationPolicyID) error

	// --- Policy routing ---

	// UpdateProjectPolicy sets (or clears when policyID is nil) the
	// project-level escalation policy override.
	UpdateProjectPolicy(ctx context.Context, orgID OrgID, id ProjectID, policyID *EscalationPolicyID) error

	// ResolvePolicyForOpen returns the EscalationPolicyID an alert should
	// escalate against, walking: routing_key.policy_id → project.policy_id →
	// org default. routingKeyID may be nil (internal triggers). Returns the
	// default policy's ID if neither routing key nor project has one set.
	// Returns ErrNotFound only when the org has no default policy at all.
	ResolvePolicyForOpen(ctx context.Context, orgID OrgID, projectID ProjectID, routingKeyID *RoutingKeyID) (EscalationPolicyID, error)

	// --- On-Call Rotations ---

	// CreateRotation inserts a new rotation. Implementations validate that
	// every user in r.UserIDs is a member of r.OrgID before writing.
	CreateRotation(ctx context.Context, r *Rotation) error
	GetRotation(ctx context.Context, orgID OrgID, id RotationID) (*Rotation, error)
	ListRotations(ctx context.Context, orgID OrgID) ([]Rotation, error)
	// UpdateRotation overwrites name, cadence, handoff, timezone, anchor,
	// and roster. Implementations validate roster membership as in Create.
	UpdateRotation(ctx context.Context, r *Rotation) error
	DeleteRotation(ctx context.Context, orgID OrgID, id RotationID) error

	// ResolveOnCall returns the user on duty for (rotation, offset) at the
	// given moment. For offset == 0 it honours any active, non-cancelled
	// override (most-recent CreatedAt wins). For offset != 0 it consults
	// the rotation roster directly via ResolveOnCallIndex. Returns nil
	// when the roster is empty or the rotation cannot be resolved.
	ResolveOnCall(ctx context.Context, orgID OrgID, rotationID RotationID, offset int, at time.Time) (*UserID, error)

	CreateRotationOverride(ctx context.Context, o *RotationOverride) error
	ListActiveOverrides(ctx context.Context, orgID OrgID, rotationID RotationID, at time.Time) ([]RotationOverride, error)
	// CancelRotationOverride sets cancelled_at. Idempotent on already-
	// cancelled rows. Tenant-scoped via orgID.
	CancelRotationOverride(ctx context.Context, orgID OrgID, id RotationOverrideID, at time.Time) error
	// RemoveUserFromAllRotations strips userID from every rotation roster
	// in orgID. Called by the member-removal handler to avoid ghost
	// roster entries who can't be paged. Returns the IDs of rotations
	// that were modified, so the caller can log meaningfully.
	RemoveUserFromAllRotations(ctx context.Context, orgID OrgID, userID UserID) ([]RotationID, error)

	// --- Agent access (keys, Lens secret, audit log) ---
	AgentAccessStore
}
