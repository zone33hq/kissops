// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

const alertColumns = `id, org_id, project_id, source, trigger_kind, severity,
    title, summary, dedup_key, payload_json, status, fired_count,
    opened_at, last_fired_at, acked_at, acked_by, resolved_at, last_notified_at, resolved_reason,
    stage_cursor, last_stage_fired_at, policy_id, assigned_to, incident_link, monitor_id`

// scanner abstracts *sql.Row and *sql.Rows so scanAlert can work with both.
type scanner interface {
	Scan(dst ...any) error
}

func (m *MetaStore) OpenAlert(ctx context.Context, a *domain.Alert) (*domain.OpenAlertResult, error) {
	if a.Status == "" {
		a.Status = domain.AlertStatusOpen
	}
	if a.FiredCount == 0 {
		a.FiredCount = 1
	}
	tx, err := m.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// 1) Check for an existing OPEN/ACKED alert with the same dedup_key in the
	//    same project. A dedup key belongs to the project that sent it, so one
	//    project can neither bump another's alert nor open the key first to
	//    squat it. COALESCE is the expression idx_alerts_dedup_open_project
	//    indexes (migration 0043): an alert with no project dedups against
	//    project-less alerts only.
	existing, err := scanAlert(tx.QueryRowContext(ctx,
		`SELECT `+alertColumns+` FROM alerts
		   WHERE org_id = ? AND COALESCE(project_id, '') = ? AND dedup_key = ? AND status != 'resolved'
		   LIMIT 1`,
		string(a.OrgID), string(a.ProjectID), a.DedupKey,
	))
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	if existing != nil {
		// Dedup bump path: update fired_count + severity only; leave policy_id
		// unchanged (the alert keeps the policy it was originally opened with).
		newSev := existing.Severity
		if severityRank(a.Severity) > severityRank(existing.Severity) {
			newSev = a.Severity
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE alerts SET fired_count = fired_count + 1, last_fired_at = ?, severity = ? WHERE id = ?`,
			a.LastFiredAt.UTC().Format(timeFmt), string(newSev), string(existing.ID),
		)
		if err != nil {
			return nil, err
		}
		// Re-read.
		updated, err := scanAlert(tx.QueryRowContext(ctx,
			`SELECT `+alertColumns+` FROM alerts WHERE id = ?`,
			string(existing.ID)))
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &domain.OpenAlertResult{Alert: updated, Opened: false}, nil
	}

	// 2) Insert a new alert. PolicyID must be set — callers are responsible for
	//    calling ResolvePolicyForOpen before invoking OpenAlert.
	if a.PolicyID == "" {
		_ = tx.Rollback()
		return nil, errors.New("OpenAlert: PolicyID must be set; call ResolvePolicyForOpen first")
	}
	payload := a.Payload
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	var monitorIDArg any
	if a.MonitorID != nil && *a.MonitorID != "" {
		monitorIDArg = string(*a.MonitorID)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO alerts (`+alertColumns+`)
		   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(a.ID), string(a.OrgID), nullString(string(a.ProjectID)),
		string(a.Source), nullString(a.TriggerKind), string(a.Severity),
		a.Title, a.Summary, a.DedupKey, payload,
		string(a.Status), a.FiredCount,
		a.OpenedAt.UTC().Format(timeFmt), a.LastFiredAt.UTC().Format(timeFmt),
		nil, nil, nil, nil, "",
		0, nil, // stage_cursor=0, last_stage_fired_at=NULL for new alerts
		string(a.PolicyID),
		nil, "", // assigned_to=NULL, incident_link='' for new alerts
		monitorIDArg,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	out, err := m.GetAlert(ctx, a.OrgID, a.ID)
	if err != nil {
		return nil, err
	}
	return &domain.OpenAlertResult{Alert: out, Opened: true}, nil
}

func (m *MetaStore) GetAlert(ctx context.Context, orgID domain.OrgID, id domain.AlertID) (*domain.Alert, error) {
	return scanAlert(m.db.SQL().QueryRowContext(ctx,
		`SELECT `+alertColumns+` FROM alerts WHERE org_id = ? AND id = ?`,
		string(orgID), string(id)))
}

func (m *MetaStore) ListOpenAlerts(ctx context.Context, orgID domain.OrgID) ([]domain.Alert, error) {
	return m.listAlerts(ctx, orgID, "status != 'resolved'", 200)
}

func (m *MetaStore) ListAlerts(ctx context.Context, orgID domain.OrgID, statusFilter string, sinceDays, limit int) ([]domain.Alert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	clause, args := alertFilterClauses(statusFilter, sinceDays)
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+alertColumns+` FROM alerts WHERE org_id = ? `+clause+
			` ORDER BY last_fired_at DESC LIMIT ?`,
		append([]any{string(orgID)}, append(args, limit)...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Alert
	for rows.Next() {
		a, err := scanAlertRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (m *MetaStore) ListAlertsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, statusFilter string, sinceDays, limit int) ([]domain.Alert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	clause, args := alertFilterClauses(statusFilter, sinceDays)
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+alertColumns+` FROM alerts WHERE org_id = ? AND project_id = ? `+clause+
			` ORDER BY last_fired_at DESC LIMIT ?`,
		append([]any{string(orgID), string(projectID)}, append(args, limit)...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Alert
	for rows.Next() {
		a, err := scanAlertRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// alertFilterClauses builds the AND-prefixed WHERE additions and args for the
// status and sinceDays filters. sinceDays <= 0 disables the age filter.
func alertFilterClauses(statusFilter string, sinceDays int) (string, []any) {
	var (
		parts []string
		args  []any
	)
	switch statusFilter {
	case "open":
		parts = append(parts, "status = 'open'")
	case "acked":
		parts = append(parts, "status = 'acked'")
	case "resolved":
		parts = append(parts, "status = 'resolved'")
	}
	if sinceDays > 0 {
		// Use the same UTC text format as the rest of the codebase; SQLite
		// compares ISO-8601 strings lexically and the format is monotonic.
		cutoff := time.Now().UTC().Add(-time.Duration(sinceDays) * 24 * time.Hour).Format(timeFmt)
		parts = append(parts, "last_fired_at >= ?")
		args = append(args, cutoff)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "AND " + strings.Join(parts, " AND "), args
}

func (m *MetaStore) listAlerts(ctx context.Context, orgID domain.OrgID, where string, limit int) ([]domain.Alert, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+alertColumns+` FROM alerts WHERE org_id = ? AND `+where+
			` ORDER BY last_fired_at DESC LIMIT ?`,
		string(orgID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Alert
	for rows.Next() {
		a, err := scanAlertRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// LookupOpenAlertByDedup returns the open or acked alert of projectID ("" for
// an alert with no project) with dedupKey, matched as OpenAlert matches it.
func (m *MetaStore) LookupOpenAlertByDedup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string) (*domain.Alert, error) {
	return scanAlert(m.db.SQL().QueryRowContext(ctx,
		`SELECT `+alertColumns+` FROM alerts
		   WHERE org_id = ? AND COALESCE(project_id, '') = ? AND dedup_key = ? AND status != 'resolved' LIMIT 1`,
		string(orgID), string(projectID), dedupKey))
}

func (m *MetaStore) AckAlert(ctx context.Context, orgID domain.OrgID, id domain.AlertID, by domain.UserID, at time.Time) error {
	res, err := m.db.SQL().ExecContext(ctx,
		`UPDATE alerts SET status='acked', acked_at = ?, acked_by = ?
		   WHERE org_id = ? AND id = ? AND status = 'open'`,
		at.UTC().Format(timeFmt), string(by), string(orgID), string(id))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Either no such alert in this org, or it's not open. Disambiguate so
		// the handler can render the right message.
		got, gerr := m.GetAlert(ctx, orgID, id)
		if gerr != nil {
			return gerr
		}
		_ = got
		return domain.ErrAlertAlreadyTransitioned
	}
	return nil
}

func (m *MetaStore) ResolveAlert(ctx context.Context, orgID domain.OrgID, id domain.AlertID, by *domain.UserID, at time.Time, reason string) error {
	res, err := m.db.SQL().ExecContext(ctx,
		`UPDATE alerts SET status='resolved', resolved_at = ?, resolved_reason = ?
		   WHERE org_id = ? AND id = ? AND status != 'resolved'`,
		at.UTC().Format(timeFmt), reason, string(orgID), string(id))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		got, gerr := m.GetAlert(ctx, orgID, id)
		if gerr != nil {
			return gerr
		}
		_ = got
		return domain.ErrAlertAlreadyTransitioned
	}
	_ = by // by is captured in the timeline event by the caller; the alerts
	// table itself has no resolved_by column (only resolved_reason).
	return nil
}

// ResolveAlertByDedupKey resolves the open or acked alert of projectID ("" for
// an alert with no project) with dedupKey, matched as OpenAlert matches it,
// if there is one.
func (m *MetaStore) ResolveAlertByDedupKey(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string, at time.Time, reason string) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE alerts SET status='resolved', resolved_at = ?, resolved_reason = ?
		   WHERE org_id = ? AND COALESCE(project_id, '') = ? AND dedup_key = ? AND status != 'resolved'`,
		at.UTC().Format(timeFmt), reason, string(orgID), string(projectID), dedupKey)
	return err
}

// severityRank returns a sortable integer for an alert severity, so the
// dedup-bump can promote (but never demote) severity on repeat firings.
func severityRank(s domain.AlertSeverity) int {
	switch s {
	case domain.SeverityInfo:
		return 1
	case domain.SeverityWarning:
		return 2
	case domain.SeverityError:
		return 3
	case domain.SeverityCritical:
		return 4
	default:
		return 0
	}
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func scanAlert(s scanner) (*domain.Alert, error) {
	a := &domain.Alert{}
	var (
		projectID, triggerKind, summary *string
		ackedAt, resolvedAt             *string
		ackedBy, resolvedReason         *string
		lastNotifiedAt                  *string
		lastStageFiredAt                *string
		policyID                        *string
		assignedTo, incidentLink        *string
		monitorID                       *string
		payload                         []byte
		openedAtStr, lastFiredAtStr     string
	)
	err := s.Scan(
		&a.ID, &a.OrgID, &projectID, &a.Source, &triggerKind, &a.Severity,
		&a.Title, &summary, &a.DedupKey, &payload, &a.Status, &a.FiredCount,
		&openedAtStr, &lastFiredAtStr, &ackedAt, &ackedBy, &resolvedAt, &lastNotifiedAt, &resolvedReason,
		&a.StageCursor, &lastStageFiredAt, &policyID, &assignedTo, &incidentLink, &monitorID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if projectID != nil {
		a.ProjectID = domain.ProjectID(*projectID)
	}
	if triggerKind != nil {
		a.TriggerKind = *triggerKind
	}
	if summary != nil {
		a.Summary = *summary
	}
	a.Payload = payload
	a.OpenedAt, _ = parseTime(openedAtStr)
	a.LastFiredAt, _ = parseTime(lastFiredAtStr)
	if ackedAt != nil {
		t, _ := parseTime(*ackedAt)
		a.AckedAt = &t
	}
	if ackedBy != nil {
		u := domain.UserID(*ackedBy)
		a.AckedBy = &u
	}
	if resolvedAt != nil {
		t, _ := parseTime(*resolvedAt)
		a.ResolvedAt = &t
	}
	if lastNotifiedAt != nil {
		t, _ := parseTime(*lastNotifiedAt)
		a.LastNotifiedAt = &t
	}
	if lastStageFiredAt != nil {
		t, _ := parseTime(*lastStageFiredAt)
		a.LastStageFiredAt = &t
	}
	if resolvedReason != nil {
		a.ResolvedReason = *resolvedReason
	}
	if policyID != nil {
		a.PolicyID = domain.EscalationPolicyID(*policyID)
	}
	if assignedTo != nil && *assignedTo != "" {
		u := domain.UserID(*assignedTo)
		a.AssignedTo = &u
	}
	if incidentLink != nil {
		a.IncidentLink = *incidentLink
	}
	if monitorID != nil && *monitorID != "" {
		mid := domain.PingMonitorID(*monitorID)
		a.MonitorID = &mid
	}
	return a, nil
}

func scanAlertRows(rows *sql.Rows) (*domain.Alert, error) {
	return scanAlert(rows)
}

// MarkAlertNotified stamps last_notified_at. DEPRECATED — the Phase A escalator
// still calls this; Task 11's rewrite will stop using it. Kept until Phase C
// cleanup drops the column.
func (m *MetaStore) MarkAlertNotified(ctx context.Context, orgID domain.OrgID, id domain.AlertID, at time.Time) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE alerts SET last_notified_at = ? WHERE org_id = ? AND id = ?`,
		at.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// --- Notification channels ---

func (m *MetaStore) CreateNotificationChannel(ctx context.Context, c *domain.NotificationChannel) error {
	cfg, _ := json.Marshal(c.Config)
	_, err := m.db.SQL().ExecContext(ctx,
		`INSERT INTO notification_channels (id, org_id, name, kind, config_json, created_at)
		   VALUES (?, ?, ?, ?, ?, ?)`,
		string(c.ID), string(c.OrgID), c.Name, string(c.Kind), cfg,
		c.CreatedAt.UTC().Format(timeFmt))
	return err
}

func (m *MetaStore) GetNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error) {
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT id, org_id, name, kind, config_json, created_at, disabled_at
		   FROM notification_channels WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return scanChannel(row)
}

func (m *MetaStore) ListNotificationChannels(ctx context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, name, kind, config_json, created_at, disabled_at
		   FROM notification_channels WHERE org_id = ? AND disabled_at IS NULL
		   ORDER BY created_at DESC`, string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.NotificationChannel
	for rows.Next() {
		c, err := scanChannelRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (m *MetaStore) DeleteNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`DELETE FROM notification_channels WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return err
}

func scanChannel(s scanner) (*domain.NotificationChannel, error) {
	c := &domain.NotificationChannel{}
	var cfg []byte
	var createdAt string
	var disabledAt *string
	err := s.Scan(&c.ID, &c.OrgID, &c.Name, &c.Kind, &cfg, &createdAt, &disabledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(cfg) > 0 {
		_ = json.Unmarshal(cfg, &c.Config)
	}
	c.CreatedAt, _ = parseTime(createdAt)
	if disabledAt != nil {
		t, _ := parseTime(*disabledAt)
		c.DisabledAt = &t
	}
	return c, nil
}

func scanChannelRows(rows *sql.Rows) (*domain.NotificationChannel, error) {
	return scanChannel(rows)
}

// --- Routing keys ---

func (m *MetaStore) CreateRoutingKey(ctx context.Context, k *domain.RoutingKey) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`INSERT INTO routing_keys (id, org_id, project_id, name, token, created_at)
		   VALUES (?, ?, ?, ?, ?, ?)`,
		string(k.ID), string(k.OrgID), string(k.ProjectID), k.Name, k.Token,
		k.CreatedAt.UTC().Format(timeFmt))
	return err
}

func (m *MetaStore) LookupRoutingKey(ctx context.Context, token string) (*domain.RoutingKey, error) {
	// Unscoped by design — pre-auth: the routing key is what yields the org.
	row := m.db.Sys().QueryRowContext(ctx,
		`SELECT id, org_id, project_id, name, token, created_at, revoked_at, policy_id
		   FROM routing_keys WHERE token = ?`, token)
	k := &domain.RoutingKey{}
	var createdAt string
	var revokedAt, policyID *string
	err := row.Scan(&k.ID, &k.OrgID, &k.ProjectID, &k.Name, &k.Token, &createdAt, &revokedAt, &policyID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt, _ = parseTime(createdAt)
	if revokedAt != nil {
		t, _ := parseTime(*revokedAt)
		k.RevokedAt = &t
	}
	if policyID != nil {
		pid := domain.EscalationPolicyID(*policyID)
		k.PolicyID = &pid
	}
	return k, nil
}

func (m *MetaStore) ListRoutingKeys(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.RoutingKey, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, project_id, name, token, created_at, revoked_at, policy_id
		   FROM routing_keys WHERE org_id = ? AND project_id = ?
		   ORDER BY created_at DESC`,
		string(orgID), string(projectID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RoutingKey
	for rows.Next() {
		k := domain.RoutingKey{}
		var createdAt string
		var revokedAt, policyID *string
		if err := rows.Scan(&k.ID, &k.OrgID, &k.ProjectID, &k.Name, &k.Token, &createdAt, &revokedAt, &policyID); err != nil {
			return nil, err
		}
		k.CreatedAt, _ = parseTime(createdAt)
		if revokedAt != nil {
			t, _ := parseTime(*revokedAt)
			k.RevokedAt = &t
		}
		if policyID != nil {
			pid := domain.EscalationPolicyID(*policyID)
			k.PolicyID = &pid
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// UpdateRoutingKeyPolicy sets or clears the routing-key-level escalation policy
// override. Passing nil clears it (alerts fall through to project / org default).
func (m *MetaStore) UpdateRoutingKeyPolicy(ctx context.Context, orgID domain.OrgID, id domain.RoutingKeyID, policyID *domain.EscalationPolicyID) error {
	var val any
	if policyID != nil {
		val = string(*policyID)
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE routing_keys SET policy_id = ? WHERE org_id = ? AND id = ?`,
		val, string(orgID), string(id))
	return err
}

// ResolvePolicyForOpen walks routing_key.policy_id → project.policy_id → org
// default and returns the first non-null EscalationPolicyID. routingKeyID may
// be nil for internal (trigger-sourced) alerts.
func (m *MetaStore) ResolvePolicyForOpen(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, routingKeyID *domain.RoutingKeyID) (domain.EscalationPolicyID, error) {
	// 1. routing_key.policy_id (only for external ingest alerts).
	if routingKeyID != nil {
		var pid *string
		err := m.db.SQL().QueryRowContext(ctx,
			`SELECT policy_id FROM routing_keys WHERE org_id = ? AND id = ?`,
			string(orgID), string(*routingKeyID),
		).Scan(&pid)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if pid != nil && *pid != "" {
			return domain.EscalationPolicyID(*pid), nil
		}
	}

	// 2. project.policy_id.
	if projectID != "" {
		var pid *string
		err := m.db.SQL().QueryRowContext(ctx,
			`SELECT policy_id FROM projects WHERE org_id = ? AND id = ?`,
			string(orgID), string(projectID),
		).Scan(&pid)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if pid != nil && *pid != "" {
			return domain.EscalationPolicyID(*pid), nil
		}
	}

	// 3. Org default policy.
	var id string
	err := m.db.SQL().QueryRowContext(ctx,
		`SELECT id FROM escalation_policies WHERE org_id = ? AND is_default = 1 LIMIT 1`,
		string(orgID),
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", domain.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return domain.EscalationPolicyID(id), nil
}

func (m *MetaStore) RevokeRoutingKey(ctx context.Context, orgID domain.OrgID, id domain.RoutingKeyID, at time.Time) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE routing_keys SET revoked_at = ? WHERE org_id = ? AND id = ?`,
		at.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// --- Escalation policies ---

func (m *MetaStore) UpsertEscalationPolicy(ctx context.Context, p *domain.EscalationPolicy) error {
	isDefault := 0
	if p.IsDefault {
		isDefault = 1
	}
	// Marshal stages_json — this is the source of truth from Task 10 onward.
	// channel_ids_json is written as a flat shadow of stage[0].ChannelIDs for
	// backward-compat with any legacy reader; it is not read by GetEscalationPolicy.
	stagesJSON, _ := json.Marshal(p.Stages)

	// Compute a shadow channel_ids_json for legacy NOT NULL satisfaction.
	// The new code path reads stages_json exclusively; channel_ids_json is kept
	// in schema for one release but never read.
	var legacyChannelIDs []domain.NotificationChannelID
	if len(p.Stages) > 0 {
		legacyChannelIDs = p.Stages[0].ChannelIDs
	}
	if legacyChannelIDs == nil {
		legacyChannelIDs = []domain.NotificationChannelID{}
	}
	channelIDsShadow, _ := json.Marshal(legacyChannelIDs)

	_, err := m.db.SQL().ExecContext(ctx, `
		INSERT INTO escalation_policies (id, org_id, name, is_default, channel_ids_json, stages_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
		    name = excluded.name,
		    is_default = excluded.is_default,
		    channel_ids_json = excluded.channel_ids_json,
		    stages_json = excluded.stages_json`,
		string(p.ID), string(p.OrgID), p.Name, isDefault, channelIDsShadow, stagesJSON,
		p.CreatedAt.UTC().Format(timeFmt))
	return err
}

// GetEscalationPolicy returns a policy by ID.
func (m *MetaStore) GetEscalationPolicy(ctx context.Context, orgID domain.OrgID, id domain.EscalationPolicyID) (*domain.EscalationPolicy, error) {
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT id, org_id, name, is_default, channel_ids_json, stages_json, created_at
		   FROM escalation_policies WHERE org_id = ? AND id = ? LIMIT 1`,
		string(orgID), string(id))
	return scanEscalationPolicy(row)
}

func (m *MetaStore) GetDefaultEscalationPolicy(ctx context.Context, orgID domain.OrgID) (*domain.EscalationPolicy, error) {
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT id, org_id, name, is_default, channel_ids_json, stages_json, created_at
		   FROM escalation_policies WHERE org_id = ? AND is_default = 1 LIMIT 1`,
		string(orgID))
	return scanEscalationPolicy(row)
}

func (m *MetaStore) ListEscalationPolicies(ctx context.Context, orgID domain.OrgID) ([]domain.EscalationPolicy, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, name, is_default, channel_ids_json, stages_json, created_at
		   FROM escalation_policies WHERE org_id = ?
		   ORDER BY is_default DESC, created_at DESC`, string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.EscalationPolicy
	for rows.Next() {
		p, err := scanEscalationPolicyRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func scanEscalationPolicy(s scanner) (*domain.EscalationPolicy, error) {
	p := &domain.EscalationPolicy{}
	var channelIDsJSON, stagesJSON []byte
	var isDefault int
	var createdAt string
	err := s.Scan(&p.ID, &p.OrgID, &p.Name, &isDefault, &channelIDsJSON, &stagesJSON, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.IsDefault = isDefault != 0
	// stages_json is the source of truth from Task 10 onward.
	// Fall back to channel_ids_json (wrapped in a single stage) only when
	// stages_json is NULL — defensive, shouldn't happen post-migration.
	if len(stagesJSON) > 0 {
		_ = json.Unmarshal(stagesJSON, &p.Stages)
	} else if len(channelIDsJSON) > 0 {
		var raw []string
		if err := json.Unmarshal(channelIDsJSON, &raw); err == nil {
			ids := make([]domain.NotificationChannelID, 0, len(raw))
			for _, s := range raw {
				ids = append(ids, domain.NotificationChannelID(s))
			}
			p.Stages = []domain.EscalationStage{{DelaySeconds: 0, ChannelIDs: ids}}
		}
	}
	p.CreatedAt, _ = parseTime(createdAt)
	return p, nil
}

func scanEscalationPolicyRows(rows *sql.Rows) (*domain.EscalationPolicy, error) {
	return scanEscalationPolicy(rows)
}

// DeleteEscalationPolicy deletes a non-default escalation policy. Returns an
// error if the policy has is_default = 1 or is not found.
func (m *MetaStore) DeleteEscalationPolicy(ctx context.Context, orgID domain.OrgID, id domain.EscalationPolicyID) error {
	// Check it exists and isn't the default.
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT is_default FROM escalation_policies WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	var isDefault int
	if err := row.Scan(&isDefault); errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	} else if err != nil {
		return err
	}
	if isDefault != 0 {
		return errors.New("cannot delete the default escalation policy")
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`DELETE FROM escalation_policies WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return err
}

// AdvanceEscalationCursor increments stage_cursor and stamps last_stage_fired_at.
// Called by the escalator after dispatching a stage's notifications.
func (m *MetaStore) AdvanceEscalationCursor(ctx context.Context, orgID domain.OrgID, alertID domain.AlertID, at time.Time) error {
	_, err := m.db.SQL().ExecContext(ctx, `
		UPDATE alerts
		   SET stage_cursor = stage_cursor + 1,
		       last_stage_fired_at = ?
		 WHERE org_id = ? AND id = ?`,
		at.UTC().Format(timeFmt), string(orgID), string(alertID))
	return err
}

// AssignAlert sets (or clears) alerts.assigned_to. Caller must have verified
// that userID belongs to orgID via IsOrgMember beforehand — the FK does not
// constrain cross-org assignment by itself.
func (m *MetaStore) AssignAlert(ctx context.Context, orgID domain.OrgID, id domain.AlertID, userID *domain.UserID) error {
	var val any
	if userID != nil {
		val = string(*userID)
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE alerts SET assigned_to = ? WHERE org_id = ? AND id = ?`,
		val, string(orgID), string(id))
	return err
}

// SetAlertLink stores or clears the per-alert incident-link URL.
func (m *MetaStore) SetAlertLink(ctx context.Context, orgID domain.OrgID, id domain.AlertID, link string) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE alerts SET incident_link = ? WHERE org_id = ? AND id = ?`,
		link, string(orgID), string(id))
	return err
}

// RecordTimeline appends an entry to alert_timeline. Never called on dedup
// bumps: 'fired' is emitted exactly once per alert lifetime.
func (m *MetaStore) RecordTimeline(ctx context.Context, alertID domain.AlertID, orgID domain.OrgID, kind string, actor, target *domain.UserID, body string, at time.Time) error {
	id, err := newTimelineID()
	if err != nil {
		return err
	}
	var actorVal, targetVal any
	if actor != nil {
		actorVal = string(*actor)
	}
	if target != nil {
		targetVal = string(*target)
	}
	_, err = m.db.SQL().ExecContext(ctx,
		`INSERT INTO alert_timeline (id, alert_id, org_id, kind, actor_user_id, target_user_id, body, created_at)
		   VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, string(alertID), string(orgID), kind, actorVal, targetVal, body,
		at.UTC().Format(timeFmt))
	return err
}

func newTimelineID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tl_" + hex.EncodeToString(b), nil
}

// ListAlertTimeline returns timeline entries ordered newest-first. When kinds
// is non-empty, results are restricted to those entry kinds.
func (m *MetaStore) ListAlertTimeline(ctx context.Context, orgID domain.OrgID, alertID domain.AlertID, kinds []string) ([]domain.AlertTimelineEntry, error) {
	query := `SELECT id, alert_id, org_id, kind, actor_user_id, target_user_id, body, created_at
	            FROM alert_timeline WHERE org_id = ? AND alert_id = ?`
	args := []any{string(orgID), string(alertID)}
	if len(kinds) > 0 {
		placeholders := make([]string, len(kinds))
		for i, k := range kinds {
			placeholders[i] = "?"
			args = append(args, k)
		}
		query += " AND kind IN (" + strings.Join(placeholders, ",") + ")"
	}
	query += " ORDER BY created_at DESC, id DESC"
	rows, err := m.db.SQL().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AlertTimelineEntry
	for rows.Next() {
		var (
			e             domain.AlertTimelineEntry
			actor, target *string
			createdAt     string
		)
		if err := rows.Scan(&e.ID, &e.AlertID, &e.OrgID, &e.Kind, &actor, &target, &e.Body, &createdAt); err != nil {
			return nil, err
		}
		if actor != nil && *actor != "" {
			u := domain.UserID(*actor)
			e.ActorID = &u
		}
		if target != nil && *target != "" {
			u := domain.UserID(*target)
			e.TargetID = &u
		}
		e.CreatedAt, _ = parseTime(createdAt)
		out = append(out, e)
	}
	return out, rows.Err()
}

// BulkUpdateStatus transitions multiple alerts in one transaction. Each row's
// UPDATE carries a from-state guard so already-transitioned rows are skipped
// silently. Returns the IDs that actually transitioned so the caller can emit
// one timeline event per transition. The `by` actor is recorded in acked_by
// for ack transitions; resolve transitions only stamp resolved_reason (the
// table has no resolved_by column).
func (m *MetaStore) BulkUpdateStatus(ctx context.Context, orgID domain.OrgID, ids []domain.AlertID, fromStates []string, toState string, actor domain.UserID, at time.Time, reason string) ([]domain.AlertID, error) {
	if len(ids) == 0 || len(fromStates) == 0 {
		return nil, nil
	}
	// Whitelist to-states so we never let an attacker rewrite this to 'open'.
	switch toState {
	case "acked", "resolved":
	default:
		return nil, errors.New("BulkUpdateStatus: invalid toState")
	}
	for _, s := range fromStates {
		switch s {
		case "open", "acked", "resolved":
		default:
			return nil, errors.New("BulkUpdateStatus: invalid fromState")
		}
	}

	tx, err := m.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	fromPlaceholders := make([]string, len(fromStates))
	fromArgs := make([]any, len(fromStates))
	for i, s := range fromStates {
		fromPlaceholders[i] = "?"
		fromArgs[i] = s
	}
	fromIn := "(" + strings.Join(fromPlaceholders, ",") + ")"
	ts := at.UTC().Format(timeFmt)

	var transitioned []domain.AlertID
	for _, id := range ids {
		var res sql.Result
		var execErr error
		switch toState {
		case "acked":
			args := append([]any{ts, string(actor), string(orgID), string(id)}, fromArgs...)
			res, execErr = tx.ExecContext(ctx,
				`UPDATE alerts SET status='acked', acked_at = ?, acked_by = ?
				   WHERE org_id = ? AND id = ? AND status IN `+fromIn, args...)
		case "resolved":
			args := append([]any{ts, reason, string(orgID), string(id)}, fromArgs...)
			res, execErr = tx.ExecContext(ctx,
				`UPDATE alerts SET status='resolved', resolved_at = ?, resolved_reason = ?
				   WHERE org_id = ? AND id = ? AND status IN `+fromIn, args...)
		}
		if execErr != nil {
			return nil, execErr
		}
		n, _ := res.RowsAffected()
		if n > 0 {
			transitioned = append(transitioned, id)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return transitioned, nil
}

// BulkAssign sets assigned_to for many alerts at once. Caller must have
// verified the target user belongs to orgID. Returns the IDs that exist in
// the org (others are silently skipped).
func (m *MetaStore) BulkAssign(ctx context.Context, orgID domain.OrgID, ids []domain.AlertID, userID *domain.UserID) ([]domain.AlertID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	tx, err := m.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var val any
	if userID != nil {
		val = string(*userID)
	}
	var changed []domain.AlertID
	for _, id := range ids {
		res, err := tx.ExecContext(ctx,
			`UPDATE alerts SET assigned_to = ? WHERE org_id = ? AND id = ?`,
			val, string(orgID), string(id))
		if err != nil {
			return nil, err
		}
		n, _ := res.RowsAffected()
		if n > 0 {
			changed = append(changed, id)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changed, nil
}

// ListOpenAlertsForMonitors returns the single most-recent open alert for
// each monitor in `ids`, scoped to org. Returns a map keyed by MonitorID.
// Used by the Monitors page to render an "alert open" pill on stale rows.
// Resolved alerts are skipped; for a monitor with multiple open alerts (an
// unusual case — dedup should collapse them), the freshest by last_fired_at
// wins.
func (m *MetaStore) ListOpenAlertsForMonitors(ctx context.Context, orgID domain.OrgID, ids []domain.PingMonitorID) (map[domain.PingMonitorID]domain.Alert, error) {
	out := make(map[domain.PingMonitorID]domain.Alert)
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, 0, len(ids)+1)
	args = append(args, string(orgID))
	for _, id := range ids {
		args = append(args, string(id))
	}
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+alertColumns+` FROM alerts
		   WHERE org_id = ? AND status != 'resolved' AND monitor_id IN (`+placeholders+`)
		   ORDER BY last_fired_at DESC`,
		args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanAlertRows(rows)
		if err != nil {
			return nil, err
		}
		if a.MonitorID == nil {
			continue
		}
		// First (most recent) row per monitor wins; ORDER BY DESC ensures it.
		if _, seen := out[*a.MonitorID]; !seen {
			out[*a.MonitorID] = *a
		}
	}
	return out, rows.Err()
}

// IsOrgMember reports whether userID has a membership row in orgID. Used by
// assign handlers to enforce tenant isolation before writing assigned_to.
func (m *MetaStore) IsOrgMember(ctx context.Context, orgID domain.OrgID, userID domain.UserID) (bool, error) {
	var one int
	err := m.db.SQL().QueryRowContext(ctx,
		`SELECT 1 FROM memberships WHERE org_id = ? AND user_id = ? LIMIT 1`,
		string(orgID), string(userID),
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
