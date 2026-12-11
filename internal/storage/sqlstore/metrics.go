// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// IngestMetrics writes a batch of SystemMetric rows. The agent typically
// sends one sample per call but the bulk path is identical.
func (s *EventStore) IngestMetrics(ctx context.Context, batch []domain.SystemMetric) error {
	if len(batch) == 0 {
		return nil
	}
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
        INSERT INTO system_metrics (
            org_id, project_id, agent_id, ts,
            cpu_pct, mem_pct, swap_pct, disk_pct, inodes_pct,
            load1, load5, load15, net_rx_bps, net_tx_bps, containers_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for i := range batch {
		m := &batch[i]
		containersJSON, err := jsonOrNull(m.Containers)
		if err != nil {
			return fmt.Errorf("encode containers: %w", err)
		}
		if _, err := stmt.ExecContext(ctx,
			string(m.OrgID), string(m.ProjectID), m.AgentID,
			m.Timestamp.UTC().Format(timeFmt),
			m.CPUPct, m.MemPct, m.SwapPct, m.DiskPct, m.InodesPct,
			m.LoadAvg1, m.LoadAvg5, m.LoadAvg15, m.NetRxBps, m.NetTxBps,
			containersJSON,
		); err != nil {
			return fmt.Errorf("insert metric: %w", err)
		}
	}
	return tx.Commit()
}

// QueryMetrics returns one named field as (ts, value) pairs over a time
// range, ordered chronologically. Used by sparkline rendering.
func (s *EventStore) QueryMetrics(ctx context.Context, q domain.MetricQuery) ([]domain.MetricPoint, error) {
	col, ok := metricFieldColumn(q.Field)
	if !ok {
		return nil, fmt.Errorf("unknown metric field: %q", q.Field)
	}
	sb := strings.Builder{}
	sb.WriteString("SELECT ts, ")
	sb.WriteString(col)
	sb.WriteString(" FROM system_metrics WHERE org_id = ? AND project_id = ?")
	args := []any{string(q.OrgID), string(q.ProjectID)}
	if q.AgentID != "" {
		sb.WriteString(" AND agent_id = ?")
		args = append(args, q.AgentID)
	}
	if !q.Since.IsZero() {
		sb.WriteString(" AND ts >= ?")
		args = append(args, q.Since.UTC().Format(timeFmt))
	}
	if !q.Until.IsZero() {
		sb.WriteString(" AND ts < ?")
		args = append(args, q.Until.UTC().Format(timeFmt))
	}
	sb.WriteString(" ORDER BY ts ASC")
	rows, err := s.db.SQL().QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.MetricPoint
	for rows.Next() {
		var (
			tsStr string
			val   float64
		)
		if err := rows.Scan(&tsStr, &val); err != nil {
			return nil, err
		}
		ts, _ := parseTime(tsStr)
		out = append(out, domain.MetricPoint{Timestamp: ts, Value: val})
	}
	return out, rows.Err()
}

// ListLatestVitals returns the most recent sample per agent_id, used by the
// hosts page table. Uses a SQLite-friendly window-free GROUP BY join.
func (s *EventStore) ListLatestVitals(
	ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID,
) ([]domain.HostVitalsLatest, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT m.agent_id, COALESCE(h.hostname, ''),
               m.ts, m.cpu_pct, m.mem_pct, m.swap_pct,
               m.disk_pct, m.inodes_pct, m.net_rx_bps, m.net_tx_bps,
               m.containers_json
        FROM system_metrics m
        INNER JOIN (
            SELECT agent_id, MAX(ts) AS max_ts
            FROM system_metrics
            WHERE org_id = ? AND project_id = ?
            GROUP BY agent_id
        ) latest
          ON latest.agent_id = m.agent_id AND latest.max_ts = m.ts
        LEFT JOIN hosts h
          ON h.org_id = ? AND h.project_id = ? AND h.agent_id = m.agent_id
        WHERE m.org_id = ? AND m.project_id = ?
        ORDER BY m.ts DESC`,
		string(orgID), string(projectID),
		string(orgID), string(projectID),
		string(orgID), string(projectID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.HostVitalsLatest
	for rows.Next() {
		var (
			v             domain.HostVitalsLatest
			tsStr         string
			containersRaw sql.RawBytes
		)
		if err := rows.Scan(
			&v.AgentID, &v.Hostname, &tsStr,
			&v.CPUPct, &v.MemPct, &v.SwapPct,
			&v.DiskPct, &v.InodesPct, &v.NetRxBps, &v.NetTxBps,
			&containersRaw,
		); err != nil {
			return nil, err
		}
		v.Timestamp, _ = parseTime(tsStr)
		if len(containersRaw) > 0 {
			_ = json.Unmarshal(containersRaw, &v.Containers)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// QueryHostSamples returns all system_metrics rows for a host's agent ids in
// the time range. Used by the host details modal to bucket+chart CPU/Mem/Disk/
// Net/Load and to aggregate per-container Docker stats. Passing a redeploy
// lineage's ids stitches the instances into one chronological series.
func (s *EventStore) QueryHostSamples(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentIDs []string, since, until time.Time) ([]domain.SystemMetric, error) {
	if len(agentIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(agentIDs))
	args := []any{string(orgID), string(projectID)}
	for i, a := range agentIDs {
		placeholders[i] = "?"
		args = append(args, a)
	}
	args = append(args, since.UTC().Format(timeFmt), until.UTC().Format(timeFmt))
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT agent_id, ts, cpu_pct, mem_pct, swap_pct, disk_pct, inodes_pct,
		       load1, load5, load15, net_rx_bps, net_tx_bps, containers_json
		FROM system_metrics
		WHERE org_id = ? AND project_id = ? AND agent_id IN (`+strings.Join(placeholders, ",")+`)
		  AND ts >= ? AND ts < ?
		ORDER BY ts ASC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SystemMetric
	for rows.Next() {
		var (
			m             domain.SystemMetric
			tsStr         string
			containersRaw sql.RawBytes
		)
		if err := rows.Scan(&m.AgentID, &tsStr, &m.CPUPct, &m.MemPct, &m.SwapPct,
			&m.DiskPct, &m.InodesPct,
			&m.LoadAvg1, &m.LoadAvg5, &m.LoadAvg15,
			&m.NetRxBps, &m.NetTxBps, &containersRaw); err != nil {
			return nil, err
		}
		m.OrgID = orgID
		m.ProjectID = projectID
		m.Timestamp, _ = parseTime(tsStr)
		if len(containersRaw) > 0 {
			_ = json.Unmarshal(containersRaw, &m.Containers)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListLatestVitalsForAgents returns the most recent sample for each given
// agent_id regardless of project_id. Used to surface metrics for hosts that
// are linked into a project but owned by another.
func (s *EventStore) ListLatestVitalsForAgents(ctx context.Context, orgID domain.OrgID, agentIDs []string) ([]domain.HostVitalsLatest, error) {
	if len(agentIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(agentIDs))
	args := []any{string(orgID)}
	for i, a := range agentIDs {
		placeholders[i] = "?"
		args = append(args, a)
	}
	args = append([]any{string(orgID)}, args...) // org for outer + org for inner
	// Build query: latest-per-agent across the org, filtered to the given IDs.
	q := `SELECT m.agent_id, COALESCE(h.hostname, ''),
		       m.ts, m.cpu_pct, m.mem_pct, m.swap_pct,
		       m.disk_pct, m.inodes_pct, m.net_rx_bps, m.net_tx_bps,
		       m.containers_json
		FROM system_metrics m
		INNER JOIN (
			SELECT agent_id, MAX(ts) AS max_ts
			FROM system_metrics
			WHERE org_id = ? AND agent_id IN (` + strings.Join(placeholders, ",") + `)
			GROUP BY agent_id
		) latest ON latest.agent_id = m.agent_id AND latest.max_ts = m.ts
		LEFT JOIN hosts h ON h.org_id = ? AND h.agent_id = m.agent_id
		WHERE m.org_id = ?
		ORDER BY m.ts DESC`
	// args layout needed: orgID (inner WHERE), agent_ids..., orgID (LEFT JOIN h), orgID (outer WHERE)
	final := []any{string(orgID)}
	for _, a := range agentIDs {
		final = append(final, a)
	}
	final = append(final, string(orgID), string(orgID))
	rows, err := s.db.SQL().QueryContext(ctx, q, final...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.HostVitalsLatest
	for rows.Next() {
		var (
			v             domain.HostVitalsLatest
			tsStr         string
			containersRaw sql.RawBytes
		)
		if err := rows.Scan(&v.AgentID, &v.Hostname, &tsStr,
			&v.CPUPct, &v.MemPct, &v.SwapPct,
			&v.DiskPct, &v.InodesPct, &v.NetRxBps, &v.NetTxBps,
			&containersRaw); err != nil {
			return nil, err
		}
		v.Timestamp, _ = parseTime(tsStr)
		if len(containersRaw) > 0 {
			_ = json.Unmarshal(containersRaw, &v.Containers)
		}
		out = append(out, v)
	}
	_ = args
	return out, rows.Err()
}

func metricFieldColumn(field string) (string, bool) {
	switch field {
	case "cpu":
		return "cpu_pct", true
	case "mem":
		return "mem_pct", true
	case "swap":
		return "swap_pct", true
	case "disk":
		return "disk_pct", true
	case "inodes":
		return "inodes_pct", true
	case "load1":
		return "load1", true
	case "load5":
		return "load5", true
	case "load15":
		return "load15", true
	case "net_rx":
		return "net_rx_bps", true
	case "net_tx":
		return "net_tx_bps", true
	}
	return "", false
}
