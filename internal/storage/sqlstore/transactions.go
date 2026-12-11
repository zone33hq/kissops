// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// hourBucketFmt is the lex-sortable hourly bucket key written into
// transaction_rollup_hourly.hour_bucket and used for prev-window queries.
const hourBucketFmt = "2006-01-02T15:00:00Z"

// HourBucketFmt is exported for engine packages that build their own statements.
const HourBucketFmt = hourBucketFmt

func (s *EventStore) IngestTransaction(ctx context.Context, t *domain.TransactionEvent) error {
	if t.ID == "" {
		return fmt.Errorf("IngestTransaction: ID is empty")
	}
	var status any
	if t.StatusCode > 0 {
		status = t.StatusCode
	} else {
		status = nil
	}
	hits := t.Hits
	if hits <= 0 {
		hits = 1
	}
	_, err := s.db.SQL().ExecContext(ctx, `
INSERT INTO transaction_events
  (id, org_id, project_id, name, method, status_code, duration_ms, hits, errors, ts)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(`+s.db.Dialect().EventConflictTarget()+`) DO NOTHING`,
		t.ID, string(t.OrgID), string(t.ProjectID),
		t.Name, t.Method, status, t.DurationMs, hits, t.Errors,
		t.Timestamp.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("insert transaction_events: %w", err)
	}
	return nil
}

// IngestTransactionBatch inserts many aggregate rows in one transaction. The
// aggregator flushes one row per active route each window; doing that as N
// implicit transactions costs N fsyncs on a connection pool of one, which
// starves every concurrent reader.
func (s *EventStore) IngestTransactionBatch(ctx context.Context, ts []*domain.TransactionEvent) error {
	if len(ts) == 0 {
		return nil
	}
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("IngestTransactionBatch begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO transaction_events
  (id, org_id, project_id, name, method, status_code, duration_ms, hits, errors, ts)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(`+s.db.Dialect().EventConflictTarget()+`) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("IngestTransactionBatch prepare: %w", err)
	}
	defer stmt.Close()

	for _, t := range ts {
		if t == nil || t.ID == "" {
			continue
		}
		var status any
		if t.StatusCode > 0 {
			status = t.StatusCode
		}
		hits := t.Hits
		if hits <= 0 {
			hits = 1
		}
		if _, err := stmt.ExecContext(ctx,
			t.ID, string(t.OrgID), string(t.ProjectID),
			t.Name, t.Method, status, t.DurationMs, hits, t.Errors,
			t.Timestamp.UTC().Format(timeFmt),
		); err != nil {
			return fmt.Errorf("IngestTransactionBatch exec: %w", err)
		}
	}
	return tx.Commit()
}

// RollupTransactionsBefore aggregates raw transaction_events with ts < before
// into transaction_rollup_hourly. Idempotent via ON CONFLICT DO UPDATE:
// re-running with the same raw data produces the same rollup row. The pruner
// calls this BEFORE deleting old raw rows.
func (s *EventStore) RollupTransactionsBefore(ctx context.Context, before time.Time) error {
	return s.RollupTransactionsBetween(ctx, time.Time{}, before)
}

// RollupTransactionsBetween aggregates raw transaction_events with ts in
// [since, before) into transaction_rollup_hourly. A zero `since` means "from
// the beginning" — convenient for a first run, but O(table): with no lower
// bound this scanned all 1.25M raw rows on the test VM (48.7s, growing ~1s a
// day) while holding the app's single SQLite connection. Prefer a bounded
// range; RollupWorker passes one.
//
// Idempotent: the UPSERT overwrites an hour's totals with the recomputed
// values rather than adding to them, so overlapping ranges are safe to re-run.
//
// SUM(hits) and SUM(errors) read from the aggregate columns instead of
// COUNT(*) and SUM(CASE WHEN status_code >= 400 …). This is mathematically
// equivalent for legacy single-request rows (hits=1, errors=0/1) AND correct
// for aggregator-emitted rows where each row stands for N requests.
// SUM(duration_ms) is "sum of (sums)" which still equals total ms.
func (s *EventStore) RollupTransactionsBetween(ctx context.Context, since, before time.Time) error {
	// Unscoped by design — instance-wide: GROUPs BY org_id across every tenant.
	args := []any{before.UTC().Format(timeFmt)}
	lower := ""
	if !since.IsZero() {
		lower = " AND ts >= ?"
		args = append(args, since.UTC().Format(timeFmt))
	}
	hourBucket := s.db.Dialect().HourBucket("ts")
	_, err := s.db.Sys().ExecContext(ctx, `
INSERT INTO transaction_rollup_hourly
  (org_id, project_id, name, method, hour_bucket, hits, sum_ms, errors)
SELECT org_id, project_id, name, COALESCE(method, ''),
       `+hourBucket+` AS hour_bucket,
       SUM(hits), COALESCE(SUM(duration_ms), 0), SUM(errors)
FROM transaction_events
WHERE ts < ?`+lower+`
GROUP BY org_id, project_id, name, COALESCE(method, ''), hour_bucket
ON CONFLICT(org_id, project_id, name, method, hour_bucket) DO UPDATE SET
  hits   = excluded.hits,
  sum_ms = excluded.sum_ms,
  errors = excluded.errors`, args...)
	if err != nil {
		return fmt.Errorf("rollup transactions: %w", err)
	}
	return nil
}

// ListEndpointStats reads the current window from transaction_events and the
// prev window from transaction_rollup_hourly. Sort column is whitelisted to
// avoid SQL injection through fmt.Sprintf.
func (s *EventStore) ListEndpointStats(ctx context.Context, q domain.EndpointStatQuery) ([]domain.EndpointStat, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 200
	}
	sortCol, sortDir := sortClause(q.SortBy, q.SortDesc)

	query := fmt.Sprintf(`
WITH cur AS (
  SELECT name,
         COALESCE(NULLIF(method, ''), '') AS method,
         SUM(hits) AS hits,
         CAST(SUM(duration_ms) AS REAL) / NULLIF(SUM(hits), 0) AS avg_ms,
         SUM(errors) AS errs
  FROM transaction_events
  WHERE org_id = ? AND project_id = ?
    AND ts >= ? AND ts < ?
  GROUP BY name, method
),
prev AS (
  SELECT name, method,
         SUM(hits) AS hits,
         CAST(SUM(sum_ms) AS REAL) / NULLIF(SUM(hits), 0) AS avg_ms
  FROM transaction_rollup_hourly
  WHERE org_id = ? AND project_id = ?
    AND hour_bucket >= ? AND hour_bucket < ?
  GROUP BY name, method
)
SELECT c.name, c.method, c.hits, c.avg_ms,
       (CAST(c.errs AS REAL) / NULLIF(c.hits, 0)) AS error_rate,
       COALESCE(p.avg_ms, 0)                       AS prev_avg_ms,
       CASE WHEN COALESCE(p.hits, 0) > 0 THEN 1 ELSE 0 END AS has_prev
FROM cur c
LEFT JOIN prev p ON p.name = c.name AND p.method = c.method
ORDER BY %s %s
LIMIT ?`, sortCol, sortDir)

	// The prev window is served from hourly buckets. Truncating both bounds
	// down silently dropped everything in the final partial hour, so the end
	// bound rounds up to the next boundary instead — the bucket holding that
	// partial hour is included rather than lost. Callers that pass hour-aligned
	// bounds (the Endpoints handler does) get an exact window either way.
	prevStartBucket := q.PrevStart.UTC().Truncate(time.Hour).Format(hourBucketFmt)
	prevEnd := q.PrevEnd.UTC()
	if t := prevEnd.Truncate(time.Hour); t.Before(prevEnd) {
		prevEnd = t.Add(time.Hour)
	}
	prevEndBucket := prevEnd.Format(hourBucketFmt)

	rows, err := s.db.SQL().QueryContext(ctx, query,
		string(q.OrgID), string(q.ProjectID),
		q.WindowStart.UTC().Format(timeFmt), q.WindowEnd.UTC().Format(timeFmt),
		string(q.OrgID), string(q.ProjectID),
		prevStartBucket, prevEndBucket,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list endpoint stats: %w", err)
	}
	defer rows.Close()

	var out []domain.EndpointStat
	for rows.Next() {
		var st domain.EndpointStat
		var avgMs sql.NullFloat64
		var errRate sql.NullFloat64
		var hasPrev int
		if err := rows.Scan(&st.Name, &st.Method, &st.Hits, &avgMs, &errRate, &st.PrevAvgMs, &hasPrev); err != nil {
			return nil, fmt.Errorf("scan endpoint stat: %w", err)
		}
		if avgMs.Valid {
			st.AvgMs = avgMs.Float64
		}
		if errRate.Valid {
			st.ErrorRate = errRate.Float64
		}
		st.HasPrev = hasPrev == 1
		out = append(out, st)
	}
	return out, rows.Err()
}

// sortClause whitelists the dynamic ORDER BY column injected into
// listEndpointStats. Unknown values fall back to (hits DESC).
func sortClause(by string, desc bool) (string, string) {
	cols := map[string]string{
		"hits":       "c.hits",
		"avg_ms":     "c.avg_ms",
		"error_rate": "error_rate",
		"delta_pct":  "(c.avg_ms - COALESCE(p.avg_ms, 0))",
	}
	col, ok := cols[by]
	if !ok {
		col = "c.hits"
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	return col, dir
}
