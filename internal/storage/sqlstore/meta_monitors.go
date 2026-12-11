// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

const monitorColumns = `id, org_id, project_id, name, kind, token,
    expected_every_seconds, grace_window_seconds, url, created_at,
    expected_status, timeout_seconds, method, tls_expires_at, body_contains, config,
    slo_target`

// UpsertPingMonitor inserts or updates one monitor. The conflict target is the
// primary key (id) alone, so the DO UPDATE carries an org guard: an id that
// already belongs to another org must not be quietly taken over. Ids are
// server-generated, so this is defence in depth rather than a live hole.
func (m *MetaStore) UpsertPingMonitor(ctx context.Context, p *domain.PingMonitor) error {
	if p.Method == "" {
		p.Method = "GET"
	}
	if p.ExpectedStatus == 0 {
		p.ExpectedStatus = 200
	}
	if p.TimeoutSeconds == 0 {
		p.TimeoutSeconds = 10
	}
	var tlsExp any
	if p.TLSExpiresAt != nil {
		tlsExp = p.TLSExpiresAt.UTC().Format(timeFmt)
	}
	var sloTarget any
	if p.SLOTarget != nil {
		sloTarget = *p.SLOTarget
	}
	cfgJSON := "{}"
	if len(p.Config) > 0 {
		if b, err := json.Marshal(p.Config); err == nil {
			cfgJSON = string(b)
		}
	}
	_, err := m.db.SQL().ExecContext(ctx, `
        INSERT INTO ping_monitors (`+monitorColumns+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            kind = excluded.kind,
            expected_every_seconds = excluded.expected_every_seconds,
            grace_window_seconds   = excluded.grace_window_seconds,
            url = excluded.url,
            expected_status  = excluded.expected_status,
            timeout_seconds  = excluded.timeout_seconds,
            method           = excluded.method,
            body_contains    = excluded.body_contains,
            config           = excluded.config,
            slo_target       = excluded.slo_target
        WHERE ping_monitors.org_id = excluded.org_id`,
		string(p.ID), string(p.OrgID), string(p.ProjectID),
		p.Name, p.Kind, p.Token,
		int(p.ExpectedEvery.Seconds()),
		int(p.GraceWindow.Seconds()),
		p.URL, p.CreatedAt.UTC().Format(timeFmt),
		p.ExpectedStatus, p.TimeoutSeconds, p.Method, tlsExp, p.BodyContains, cfgJSON,
		sloTarget,
	)
	return err
}

// UpdateMonitorTLSExpiry refreshes tls_expires_at; pass nil to NULL it out.
func (m *MetaStore) UpdateMonitorTLSExpiry(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID, expiry *time.Time) error {
	var v any
	if expiry != nil {
		v = expiry.UTC().Format(timeFmt)
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE ping_monitors SET tls_expires_at = ? WHERE org_id = ? AND id = ?`,
		v, string(orgID), string(id))
	return err
}

func (m *MetaStore) GetPingMonitor(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID) (*domain.PingMonitor, error) {
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT `+monitorColumns+` FROM ping_monitors WHERE id = ? AND org_id = ?`,
		string(id), string(orgID))
	return scanMonitorRow(row)
}

func (m *MetaStore) LookupPingMonitorByToken(ctx context.Context, token string) (*domain.PingMonitor, error) {
	// Unscoped by design — pre-auth: cron/uptime ping URLs carry only the token.
	row := m.db.Sys().QueryRowContext(ctx,
		`SELECT `+monitorColumns+` FROM ping_monitors WHERE token = ?`, token)
	return scanMonitorRow(row)
}

func (m *MetaStore) ListPingMonitors(ctx context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+monitorColumns+` FROM ping_monitors WHERE org_id = ? ORDER BY created_at DESC`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PingMonitor
	for rows.Next() {
		p, err := scanMonitorRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (m *MetaStore) ListPingMonitorsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.PingMonitor, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+monitorColumns+` FROM ping_monitors WHERE org_id = ? AND project_id = ? ORDER BY created_at DESC`,
		string(orgID), string(projectID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PingMonitor
	for rows.Next() {
		p, err := scanMonitorRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// ListActiveMonitors lists every monitor whose kind is actively probed —
// everything but cron (domain.IsActiveMonitorKind) — not just "uptime": the
// alerting triggers that read this (UptimeDown, TLSExpiring) must see a tcp
// or dns monitor too, or a failing one never opens an alert.
func (m *MetaStore) ListActiveMonitors(ctx context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+monitorColumns+` FROM ping_monitors WHERE org_id = ? AND kind <> 'cron'`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PingMonitor
	for rows.Next() {
		p, err := scanMonitorRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (m *MetaStore) DeletePingMonitor(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`DELETE FROM ping_monitors WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return err
}

func scanMonitor(scan func(...any) error) (*domain.PingMonitor, error) {
	p := &domain.PingMonitor{}
	var (
		expSec, graceSec int
		ts               string
		url              *string
		expStatus        int
		timeoutSec       int
		method           string
		tlsExp           *string
		cfgRaw           string
		sloTarget        *float64
	)
	err := scan(&p.ID, &p.OrgID, &p.ProjectID, &p.Name, &p.Kind, &p.Token,
		&expSec, &graceSec, &url, &ts,
		&expStatus, &timeoutSec, &method, &tlsExp, &p.BodyContains, &cfgRaw,
		&sloTarget)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	// A row must always list: empty or malformed JSON yields an empty, never
	// nil, map rather than an error.
	p.Config = map[string]string{}
	if len(cfgRaw) > 0 {
		var cfg map[string]string
		if err := json.Unmarshal([]byte(cfgRaw), &cfg); err == nil && cfg != nil {
			p.Config = cfg
		}
	}
	if url != nil {
		p.URL = *url
	}
	p.ExpectedEvery = time.Duration(expSec) * time.Second
	p.GraceWindow = time.Duration(graceSec) * time.Second
	p.CreatedAt, _ = parseTime(ts)
	p.ExpectedStatus = expStatus
	p.TimeoutSeconds = timeoutSec
	p.Method = method
	if tlsExp != nil {
		if t, err := parseTime(*tlsExp); err == nil {
			p.TLSExpiresAt = &t
		}
	}
	p.SLOTarget = sloTarget
	return p, nil
}

func scanMonitorRow(r *sql.Row) (*domain.PingMonitor, error)   { return scanMonitor(r.Scan) }
func scanMonitorRows(r *sql.Rows) (*domain.PingMonitor, error) { return scanMonitor(r.Scan) }

// ListSnoozedProjects returns the org's projects currently inside a declared
// maintenance window — the same `projects.snoozed_until` that already holds
// alert notifications (alerting/escalator.go).
//
// The prober calls this once per org per tick and marks the probes it takes
// inside a window, so the availability figure can ignore them while the
// warroom, the history and the pager keep the truth. Read at probe time on
// purpose: a snooze set after a failure was recorded changes nothing, which is
// what stops a deploy snooze from becoming a retroactive excuse.
func (m *MetaStore) ListSnoozedProjects(ctx context.Context, orgID domain.OrgID, now time.Time) ([]domain.ProjectID, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id FROM projects
         WHERE org_id = ? AND snoozed_until IS NOT NULL AND snoozed_until > ?`,
		string(orgID), now.UTC().Format(timeFmt))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProjectID
	for rows.Next() {
		var id domain.ProjectID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
