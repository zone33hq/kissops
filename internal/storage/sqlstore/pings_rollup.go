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

// rollupCols is the column list every rollup read shares, in the order
// scanRollup expects.
var rollupCols = func() string {
	cols := "oks, fails, sum_ms, max_ms, unmeasured, maintenance"
	for i := 0; i < domain.LatencyBucketCount; i++ {
		cols += ", b" + strconv.Itoa(i)
	}
	return cols
}()

// sumRollupCols is the same list aggregated, for a window that spans days.
var sumRollupCols = func() string {
	cols := "SUM(oks), SUM(fails), SUM(sum_ms), MAX(max_ms), SUM(unmeasured), SUM(maintenance)"
	for i := 0; i < domain.LatencyBucketCount; i++ {
		cols += ", SUM(b" + strconv.Itoa(i) + ")"
	}
	return cols
}()

// scanDest returns the scan targets for rollupCols/sumRollupCols against w.
func scanDest(w *domain.UptimeWindow) []any {
	dest := []any{&w.OKs, &w.Fails, &w.SumMS, &w.MaxMS, &w.Unmeasured, &w.Maintenance}
	for i := range w.Buckets {
		dest = append(dest, &w.Buckets[i])
	}
	return dest
}

// UptimeWindowsForOrg returns one summed window per monitor of an org over the
// inclusive day range [since, until], keyed by monitor.
//
// One query for the whole page: the monitors list and the status page both ask
// "every monitor, last 90 days", and doing that per monitor would be a 25-query
// page on-prem. Monitors with no probes in the range are absent from the map —
// callers treat a missing entry as "no data", which is not the same as 100%.
func (s *EventStore) UptimeWindowsForOrg(ctx context.Context, orgID domain.OrgID, since, until time.Time) (map[domain.PingMonitorID]domain.UptimeWindow, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT monitor_id, `+sumRollupCols+`
        FROM ping_rollup_daily
        WHERE org_id = ? AND day >= ? AND day <= ?
        GROUP BY monitor_id`,
		string(orgID), since.UTC().Format(dayFmt), until.UTC().Format(dayFmt))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[domain.PingMonitorID]domain.UptimeWindow{}
	for rows.Next() {
		var w domain.UptimeWindow
		if err := rows.Scan(append([]any{&w.MonitorID}, scanDest(&w)...)...); err != nil {
			return nil, err
		}
		out[w.MonitorID] = w
	}
	return out, rows.Err()
}

// UptimeDaysForMonitor returns one entry per calendar day in the inclusive
// range [since, until], oldest first, including days with no probes at all —
// the status page's 90 cells are positional, so a gap has to stay a gap rather
// than shifting every later day one place left.
func (s *EventStore) UptimeDaysForMonitor(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID, since, until time.Time) ([]domain.UptimeDay, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT day, `+rollupCols+`
        FROM ping_rollup_daily
        WHERE org_id = ? AND monitor_id = ? AND day >= ? AND day <= ?`,
		string(orgID), string(monitorID),
		since.UTC().Format(dayFmt), until.UTC().Format(dayFmt))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byDay := map[string]domain.UptimeWindow{}
	for rows.Next() {
		var day string
		var w domain.UptimeWindow
		if err := rows.Scan(append([]any{&day}, scanDest(&w)...)...); err != nil {
			return nil, err
		}
		w.MonitorID = monitorID
		byDay[day] = w
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	start := since.UTC().Truncate(24 * time.Hour)
	end := until.UTC().Truncate(24 * time.Hour)
	var out []domain.UptimeDay
	for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
		out = append(out, domain.UptimeDay{Day: d, UptimeWindow: byDay[d.Format(dayFmt)]})
	}
	return out, nil
}

// bucketCase renders the CASE expression counting successful probes in bucket i,
// using the same bounds as domain.BucketFor so the recompute and the write path
// cannot drift apart.
func bucketCase(i int) string {
	cond := countedOK
	bounds := domain.LatencyBucketBounds
	switch {
	case i == 0:
		cond += " AND duration_ms <= " + strconv.FormatInt(bounds[0], 10)
	case i < len(bounds):
		cond += " AND duration_ms > " + strconv.FormatInt(bounds[i-1], 10) +
			" AND duration_ms <= " + strconv.FormatInt(bounds[i], 10)
	default: // overflow
		cond += " AND duration_ms > " + strconv.FormatInt(bounds[len(bounds)-1], 10)
	}
	return "SUM(CASE WHEN " + cond + " THEN 1 ELSE 0 END)"
}

// countedOK and countedFail are the predicates the live write path applies in
// Go: a sample counts only when it was not taken inside a declared maintenance
// window, and 'unknown' never counts at all. Shared by every CASE below so the
// repair path cannot drift from RecordPing.
const (
	countedOK   = "status = 'ok'   AND counted = 1"
	countedFail = "status = 'fail' AND counted = 1"
)

// RollupPingsBetween recomputes ping_rollup_daily from raw ping_events for days
// touched by [since, before), writing ABSOLUTE values: re-running it is
// idempotent, and it repairs a rollup that drifted rather than adding to it.
//
// This is the backfill-and-repair path, not the write path — RecordPing keeps
// the rollup current incrementally (see pings.go). Run it once after deploying
// the rollup to pick up the raw history that is still inside PingsDays, and by
// hand if the two tables ever disagree.
//
// A zero `since` means "from the beginning". The statement groups by org_id, so
// it is tenant-agnostic by shape: under Postgres row-level security it rolls up
// exactly the org the context is scoped to, and under SQLite it covers every
// org in one pass. Either way the result for a given day is the same, because
// the values are absolute.
//
// It reads ping_events by time, which idx_ping_events_monitor(monitor_id, ts)
// does not cover, so it may scan the table. That is acceptable for a tool run
// by hand or once per environment at rollout — and it is the reason the hot
// path keeps the rollup current itself instead of being served by an index
// added to the busiest table in the schema.
func (s *EventStore) RollupPingsBetween(ctx context.Context, since, before time.Time) error {
	cols, sels, sets := "", "", ""
	for i := 0; i < domain.LatencyBucketCount; i++ {
		b := "b" + strconv.Itoa(i)
		cols += ", " + b
		sels += ",\n               " + bucketCase(i)
		sets += ",\n          " + b + " = excluded." + b
	}
	args := []any{before.UTC().Format(timeFmt)}
	sinceClause := ""
	if !since.IsZero() {
		sinceClause = " AND ts >= ?"
		args = append(args, since.UTC().Format(timeFmt))
	}
	day := s.db.Dialect().DayPrefix("ts")
	_, err := s.db.SQL().ExecContext(ctx, `
        INSERT INTO ping_rollup_daily (org_id, monitor_id, day, oks, fails, sum_ms, max_ms, unmeasured, maintenance`+cols+`)
        SELECT org_id, monitor_id, `+day+` AS day,
               SUM(CASE WHEN `+countedOK+`   THEN 1 ELSE 0 END),
               SUM(CASE WHEN `+countedFail+` THEN 1 ELSE 0 END),
               SUM(CASE WHEN `+countedOK+`   THEN duration_ms ELSE 0 END),
               MAX(CASE WHEN `+countedOK+`   THEN duration_ms ELSE 0 END),
               SUM(CASE WHEN status = 'unknown' AND counted = 1 THEN 1 ELSE 0 END),
               SUM(CASE WHEN counted = 0 THEN 1 ELSE 0 END)`+sels+`
        FROM ping_events
        WHERE ts < ?`+sinceClause+`
        GROUP BY org_id, monitor_id, `+day+`
        ON CONFLICT(org_id, monitor_id, day) DO UPDATE SET
          oks         = excluded.oks,
          fails       = excluded.fails,
          sum_ms      = excluded.sum_ms,
          max_ms      = excluded.max_ms,
          unmeasured  = excluded.unmeasured,
          maintenance = excluded.maintenance`+sets,
		args...)
	return err
}

// HasPingRollup reports whether an org has any rollup row at all.
//
// It answers exactly one question — "has this org been backfilled yet?" — for
// the one-shot boot backfill. A LIMIT 1 on the primary key's org prefix, so it
// costs the same on an instance with four monitors and one with four thousand.
func (s *EventStore) HasPingRollup(ctx context.Context, orgID domain.OrgID) (bool, error) {
	var one int
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT 1 FROM ping_rollup_daily WHERE org_id = ? LIMIT 1`, string(orgID)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
