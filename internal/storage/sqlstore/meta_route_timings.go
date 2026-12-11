// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// routeTimingUpsert is built per dialect because of one line: the additive
// merge takes the larger of the two max_ms values, and the two-argument scalar
// MAX is spelled GREATEST in Postgres. The column, placeholder and DO UPDATE
// lists live together here so the three stay in step.
func routeTimingUpsert(d Dialect) string {
	return `
INSERT INTO route_timings_hourly
  (org_id, route, hour_bucket, sample_count, sum_ms, max_ms,
   b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(org_id, route, hour_bucket) DO UPDATE SET
  sample_count = route_timings_hourly.sample_count + excluded.sample_count,
  sum_ms       = route_timings_hourly.sum_ms       + excluded.sum_ms,
  max_ms       = ` + d.Greatest("route_timings_hourly.max_ms", "excluded.max_ms") + `,
  b0  = route_timings_hourly.b0  + excluded.b0,
  b1  = route_timings_hourly.b1  + excluded.b1,
  b2  = route_timings_hourly.b2  + excluded.b2,
  b3  = route_timings_hourly.b3  + excluded.b3,
  b4  = route_timings_hourly.b4  + excluded.b4,
  b5  = route_timings_hourly.b5  + excluded.b5,
  b6  = route_timings_hourly.b6  + excluded.b6,
  b7  = route_timings_hourly.b7  + excluded.b7,
  b8  = route_timings_hourly.b8  + excluded.b8,
  b9  = route_timings_hourly.b9  + excluded.b9,
  b10 = route_timings_hourly.b10 + excluded.b10`
}

// UpsertRouteTimings merges rows into route_timings_hourly additively, so that
// repeated flushes — including from other app instances in the SaaS topology —
// accumulate onto one row per (org, route, hour). All rows go in one tx.
func (s *MetaStore) UpsertRouteTimings(ctx context.Context, rows []domain.RouteTimingRow) error {
	// Unscoped by design — instance-wide: one cross-org batch per flush, org_id may be ''.
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Sys().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("UpsertRouteTimings begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, routeTimingUpsert(s.db.Dialect()))
	if err != nil {
		return fmt.Errorf("UpsertRouteTimings prepare: %w", err)
	}
	defer stmt.Close()

	for _, r := range rows {
		args := []any{
			string(r.OrgID), r.Route, r.HourBucket.UTC().Format(hourBucketFmt),
			r.SampleCount, r.SumMS, r.MaxMS,
		}
		for i := 0; i < domain.LatencyBucketCount; i++ {
			args = append(args, r.Buckets[i])
		}
		if _, err := stmt.ExecContext(ctx, args...); err != nil {
			return fmt.Errorf("UpsertRouteTimings exec: %w", err)
		}
	}
	return tx.Commit()
}

// ListRouteTimings returns one row per (route, hour) for orgID in [since, until].
//
// The upper bound is inclusive, not exclusive. hour_bucket is formatted with
// hourBucketFmt, which floors to the top of the hour, so a caller passing
// until = time.Now() (the common case — see usage.go) gets back an "until"
// string that names the *current*, still-accumulating bucket. An exclusive
// `< until` would then discard every sample already flushed into that bucket
// this hour — the newest data is always the data the page most wants to
// show — so this must stay `<=` in step with any caller relying on "give me
// up to right now".
func (s *MetaStore) ListRouteTimings(ctx context.Context, orgID domain.OrgID, since, until time.Time) ([]domain.RouteTimingRow, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT route, hour_bucket, sample_count, sum_ms, max_ms,
		       b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10
		  FROM route_timings_hourly
		 WHERE org_id = ? AND hour_bucket >= ? AND hour_bucket <= ?
		 ORDER BY route, hour_bucket`,
		string(orgID),
		since.UTC().Format(hourBucketFmt),
		until.UTC().Format(hourBucketFmt))
	if err != nil {
		return nil, fmt.Errorf("ListRouteTimings: %w", err)
	}
	defer rows.Close()

	var out []domain.RouteTimingRow
	for rows.Next() {
		var (
			r      domain.RouteTimingRow
			bucket string
		)
		dest := []any{&r.Route, &bucket, &r.SampleCount, &r.SumMS, &r.MaxMS}
		for i := 0; i < domain.LatencyBucketCount; i++ {
			dest = append(dest, &r.Buckets[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, fmt.Errorf("ListRouteTimings scan: %w", err)
		}
		ts, err := time.Parse(hourBucketFmt, bucket)
		if err != nil {
			return nil, fmt.Errorf("ListRouteTimings parse hour %q: %w", bucket, err)
		}
		r.OrgID = orgID
		r.HourBucket = ts
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneRouteTimings deletes aggregates older than before.
func (s *MetaStore) PruneRouteTimings(ctx context.Context, before time.Time) (int64, error) {
	// Unscoped by design — instance-wide: diagnostics on fixed 90-day retention.
	res, err := s.db.Sys().ExecContext(ctx,
		`DELETE FROM route_timings_hourly WHERE hour_bucket < ?`,
		before.UTC().Format(hourBucketFmt))
	if err != nil {
		return 0, fmt.Errorf("PruneRouteTimings: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
