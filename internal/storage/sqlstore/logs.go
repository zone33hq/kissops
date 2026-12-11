// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

const rawMaxBytes = 16 * 1024

func (s *EventStore) IngestLogs(ctx context.Context, batch []domain.LogEvent) error {
	if len(batch) == 0 {
		return nil
	}
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `INSERT INTO logs
        (org_id, project_id, category, ts, level, source, raw)
        VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for i := range batch {
		e := &batch[i]
		cat := strings.ToLower(e.Category)
		if cat != "app" && cat != "access" && cat != "audit" {
			cat = "app"
		}
		lvl := normalizeLevel(e.Level)
		raw := e.Raw
		if len(raw) > rawMaxBytes {
			raw = raw[:rawMaxBytes]
		}
		if _, err := stmt.ExecContext(ctx,
			string(e.OrgID), string(e.ProjectID),
			cat,
			e.Timestamp.UTC().Format(timeFmt),
			lvl, e.Source, raw,
		); err != nil {
			return fmt.Errorf("insert log: %w", err)
		}
	}
	return tx.Commit()
}

func normalizeLevel(s string) string {
	switch strings.ToLower(s) {
	case "debug", "info", "warning", "error", "critical":
		return strings.ToLower(s)
	case "warn":
		return "warning"
	case "err":
		return "error"
	case "fatal":
		return "critical"
	default:
		return "info"
	}
}

func (s *EventStore) SearchLogs(ctx context.Context, q domain.LogQuery) ([]domain.LogEvent, error) {
	sb := strings.Builder{}
	sb.WriteString(`SELECT category, ts, level, source, raw
        FROM logs WHERE org_id = ? AND project_id = ?`)
	args := []any{string(q.OrgID), string(q.ProjectID)}

	if q.Category != "" {
		sb.WriteString(" AND category = ?")
		args = append(args, strings.ToLower(q.Category))
	}
	if !q.Since.IsZero() {
		sb.WriteString(" AND ts >= ?")
		args = append(args, q.Since.UTC().Format(timeFmt))
	}
	if !q.Until.IsZero() {
		sb.WriteString(" AND ts < ?")
		args = append(args, q.Until.UTC().Format(timeFmt))
	}
	if q.Level != "" {
		sb.WriteString(" AND level = ?")
		args = append(args, strings.ToLower(q.Level))
	}
	if q.Search != "" {
		sb.WriteString(" AND CAST(raw AS TEXT) LIKE ?")
		args = append(args, "%"+q.Search+"%")
	}

	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	sb.WriteString(" ORDER BY ts DESC LIMIT ?")
	args = append(args, limit)
	if q.Offset > 0 {
		sb.WriteString(" OFFSET ?")
		args = append(args, q.Offset)
	}

	rows, err := s.db.SQL().QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.LogEvent
	for rows.Next() {
		e := domain.LogEvent{OrgID: q.OrgID, ProjectID: q.ProjectID}
		var (
			tsStr string
			src   *string
			raw   []byte
		)
		if err := rows.Scan(&e.Category, &tsStr, &e.Level, &src, &raw); err != nil {
			return nil, err
		}
		e.Timestamp, _ = parseTime(tsStr)
		if src != nil {
			e.Source = *src
		}
		e.Raw = raw
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *EventStore) CountLogsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error) {
	var n int64
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT count(*) FROM logs WHERE org_id = ? AND project_id = ? AND ts >= ? AND ts < ?`,
		string(orgID), string(projectID),
		since.UTC().Format(timeFmt), until.UTC().Format(timeFmt)).Scan(&n)
	return n, err
}

func (s *EventStore) ContextLogs(ctx context.Context, q domain.ContextQuery) ([]domain.LogEvent, error) {
	before := q.Before
	if before <= 0 {
		before = 20
	}
	after := q.After
	if after <= 0 {
		after = 20
	}
	aroundStr := q.Around.UTC().Format(timeFmt)

	// Rows BEFORE: fetch DESC then reverse for chronological order.
	beforeRows, err := s.queryContextSide(ctx, q.OrgID, q.ProjectID, q.Source, q.Category,
		`AND ts < ? ORDER BY ts DESC LIMIT ?`, aroundStr, before)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(beforeRows)-1; i < j; i, j = i+1, j-1 {
		beforeRows[i], beforeRows[j] = beforeRows[j], beforeRows[i]
	}

	afterRows, err := s.queryContextSide(ctx, q.OrgID, q.ProjectID, q.Source, q.Category,
		`AND ts >= ? ORDER BY ts ASC LIMIT ?`, aroundStr, after)
	if err != nil {
		return nil, err
	}
	return append(beforeRows, afterRows...), nil
}

func (s *EventStore) queryContextSide(
	ctx context.Context, org domain.OrgID, proj domain.ProjectID,
	source, category, where string, tsArg string, limit int,
) ([]domain.LogEvent, error) {
	q := `SELECT category, ts, level, source, raw FROM logs
          WHERE org_id = ? AND project_id = ? AND source = ? `
	args := []any{string(org), string(proj), source}
	// An empty category keeps the original "any category" behaviour the
	// human log pages rely on; the agent API always names one.
	if category != "" {
		q += `AND category = ? `
		args = append(args, strings.ToLower(category))
	}
	rows, err := s.db.SQL().QueryContext(ctx, q+where, append(args, tsArg, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.LogEvent
	for rows.Next() {
		e := domain.LogEvent{OrgID: org, ProjectID: proj, Source: source}
		var (
			tsStr string
			src   *string
			raw   []byte
		)
		if err := rows.Scan(&e.Category, &tsStr, &e.Level, &src, &raw); err != nil {
			return nil, err
		}
		e.Timestamp, _ = parseTime(tsStr)
		if src != nil {
			e.Source = *src
		}
		e.Raw = raw
		out = append(out, e)
	}
	return out, rows.Err()
}
