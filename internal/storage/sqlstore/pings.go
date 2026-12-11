// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// dayFmt is the UTC day key written into ping_rollup_daily.day. Lex-sortable,
// so a window is a plain string range and no date function is needed.
const dayFmt = "2006-01-02"

// DayFmt is dayFmt for the Postgres package, which prunes the same table.
const DayFmt = dayFmt

// execer is the subset of *sql.Tx and *sql.DB the rollup upsert needs, so the
// same statement serves the write path (inside RecordPing's transaction) and
// the repair path.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// RecordPing stores one probe result and folds it into that monitor's daily
// rollup, in one transaction: the 90-day SLA figure is read from the rollup
// alone (ping_events is pruned at PingsDays), so a row that exists in only one
// of the two tables is a figure that is quietly wrong. RollupPingsBetween
// repairs a divergence from any other cause.
func (s *EventStore) RecordPing(ctx context.Context, p *domain.PingEvent) error {
	if p.Status == "" {
		p.Status = "ok"
	}
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	counted := 1
	if p.Excluded {
		counted = 0
	}
	if _, err := tx.ExecContext(ctx, `
        INSERT INTO ping_events (org_id, monitor_id, ts, status, duration_ms, source_ip, detail, counted)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		string(p.OrgID), string(p.MonitorID),
		p.Timestamp.UTC().Format(timeFmt),
		p.Status, p.DurationMS, p.SourceIP, p.Detail, counted,
	); err != nil {
		return err
	}
	if err := addToPingRollup(ctx, tx, p); err != nil {
		return err
	}
	return tx.Commit()
}

// addToPingRollup folds one ping into ping_rollup_daily with additive counters.
//
// Latency (sum_ms, max_ms, b*) counts successful probes only: a timed-out probe
// reports its timeout as a duration, and letting that in would make p95 a
// measure of the timeout setting rather than of the service. Availability
// counts every probe, in oks and fails.
//
// Only 'ok' and 'fail' are counted at all. Cron monitors also post 'start',
// which is neither a success nor a failure of anything.
func addToPingRollup(ctx context.Context, tx execer, p *domain.PingEvent) error {
	var oks, fails, unmeasured, maintenance int64
	switch {
	// Maintenance first: a failure inside a declared window keeps its status
	// everywhere else, but must not reach either term of the fraction. Both ok
	// and fail are excluded — dropping only the failures would bias the figure
	// upward.
	case p.Excluded:
		maintenance = 1
	case p.Status == "ok":
		oks = 1
	case p.Status == "fail":
		fails = 1
	case p.Status == "unknown":
		unmeasured = 1
	default:
		// 'start' and anything else: neither a success nor a failure of
		// anything, and not an exclusion worth reporting either.
		return nil
	}
	var sumMS, maxMS int64
	bucket := -1
	if oks == 1 {
		sumMS, maxMS = p.DurationMS, p.DurationMS
		bucket = domain.BucketFor(p.DurationMS)
	}
	cols, vals, args := "", "", []any{
		string(p.OrgID), string(p.MonitorID),
		p.Timestamp.UTC().Format(dayFmt),
		oks, fails, sumMS, maxMS, unmeasured, maintenance,
	}
	sets := ""
	for i := 0; i < domain.LatencyBucketCount; i++ {
		b := "b" + strconv.Itoa(i)
		cols += ", " + b
		vals += ", ?"
		var n int64
		if i == bucket {
			n = 1
		}
		args = append(args, n)
		sets += ",\n          " + b + " = ping_rollup_daily." + b + " + excluded." + b
	}
	_, err := tx.ExecContext(ctx, `
        INSERT INTO ping_rollup_daily (org_id, monitor_id, day, oks, fails, sum_ms, max_ms, unmeasured, maintenance`+cols+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?`+vals+`)
        ON CONFLICT(org_id, monitor_id, day) DO UPDATE SET
          oks         = ping_rollup_daily.oks         + excluded.oks,
          fails       = ping_rollup_daily.fails       + excluded.fails,
          unmeasured  = ping_rollup_daily.unmeasured  + excluded.unmeasured,
          maintenance = ping_rollup_daily.maintenance + excluded.maintenance,
          sum_ms = ping_rollup_daily.sum_ms + excluded.sum_ms,
          max_ms = CASE WHEN excluded.max_ms > ping_rollup_daily.max_ms
                        THEN excluded.max_ms ELSE ping_rollup_daily.max_ms END`+sets,
		args...)
	return err
}

func (s *EventStore) LastPing(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID) (*domain.PingEvent, error) {
	row := s.db.SQL().QueryRowContext(ctx, `
        SELECT org_id, monitor_id, ts, status, duration_ms, source_ip, detail
        FROM ping_events WHERE org_id = ? AND monitor_id = ? ORDER BY ts DESC LIMIT 1`,
		string(orgID), string(monitorID))
	p := &domain.PingEvent{}
	var (
		ts       string
		sourceIP *string
	)
	err := row.Scan(&p.OrgID, &p.MonitorID, &ts, &p.Status, &p.DurationMS, &sourceIP, &p.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if sourceIP != nil {
		p.SourceIP = *sourceIP
	}
	p.Timestamp, _ = parseTime(ts)
	return p, nil
}

// RecentPings returns a monitor's n newest probe results, newest first.
//
// Serves alerting's confirmation rule: one failed probe is a blip, three in a
// row is an outage, so the trigger needs a small window rather than just the
// last row. Covered by idx_ping_events_monitor(monitor_id, ts DESC), so it is
// an index read of n rows however large the table has grown.
func (s *EventStore) RecentPings(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID, n int) ([]domain.PingEvent, error) {
	if n <= 0 {
		return nil, nil
	}
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT org_id, monitor_id, ts, status, duration_ms, source_ip, detail
        FROM ping_events
        WHERE org_id = ? AND monitor_id = ?
        ORDER BY ts DESC
        LIMIT ?`,
		string(orgID), string(monitorID), n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PingEvent
	for rows.Next() {
		var (
			p        domain.PingEvent
			ts       string
			sourceIP *string
		)
		if err := rows.Scan(&p.OrgID, &p.MonitorID, &ts, &p.Status, &p.DurationMS, &sourceIP, &p.Detail); err != nil {
			return nil, err
		}
		if sourceIP != nil {
			p.SourceIP = *sourceIP
		}
		p.Timestamp, _ = parseTime(ts)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListPingEventsSince returns events for a monitor newer than `since`, oldest
// first. Used to build the 24h sparkline on the Monitors page. Capped at 2000
// rows so a misbehaving prober can't bloat the response.
func (s *EventStore) ListPingEventsSince(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID, since time.Time) ([]domain.PingEvent, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT org_id, monitor_id, ts, status, duration_ms, source_ip, detail
        FROM ping_events
        WHERE org_id = ? AND monitor_id = ? AND ts >= ?
        ORDER BY ts ASC
        LIMIT 2000`,
		string(orgID), string(monitorID), since.UTC().Format(timeFmt))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PingEvent
	for rows.Next() {
		var (
			p        domain.PingEvent
			ts       string
			sourceIP *string
		)
		if err := rows.Scan(&p.OrgID, &p.MonitorID, &ts, &p.Status, &p.DurationMS, &sourceIP, &p.Detail); err != nil {
			return nil, err
		}
		if sourceIP != nil {
			p.SourceIP = *sourceIP
		}
		p.Timestamp, _ = parseTime(ts)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *EventStore) ListLatePings(ctx context.Context, orgID domain.OrgID, asOf time.Time) ([]domain.PingMonitor, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT m.id, m.org_id, m.project_id, m.name, m.kind, m.token,
               m.expected_every_seconds, m.grace_window_seconds, m.url, m.created_at,
               COALESCE((SELECT MAX(ts) FROM ping_events e
                          WHERE e.org_id = m.org_id AND e.monitor_id = m.id), '')
        FROM ping_monitors m
        WHERE m.org_id = ?`, string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PingMonitor
	for rows.Next() {
		var (
			p                 domain.PingMonitor
			expSec, graceSec  int
			tsCreated, tsLast string
			url               *string
		)
		if err := rows.Scan(&p.ID, &p.OrgID, &p.ProjectID, &p.Name, &p.Kind, &p.Token,
			&expSec, &graceSec, &url, &tsCreated, &tsLast); err != nil {
			return nil, err
		}
		if url != nil {
			p.URL = *url
		}
		p.ExpectedEvery = time.Duration(expSec) * time.Second
		p.GraceWindow = time.Duration(graceSec) * time.Second
		p.CreatedAt, _ = parseTime(tsCreated)
		if tsLast == "" {
			if asOf.Sub(p.CreatedAt) > p.ExpectedEvery+p.GraceWindow {
				out = append(out, p)
			}
			continue
		}
		last, _ := parseTime(tsLast)
		if asOf.Sub(last) > p.ExpectedEvery+p.GraceWindow {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}
