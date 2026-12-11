// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// pruneChunkSize bounds every DELETE the pruner issues. The store runs on a
// single pooled connection (see Open's SetMaxOpenConns(1)), so one unbounded
// DELETE holds that connection for as long as it takes — on a busy instance
// that was 90-160 seconds a day, during which probes, agent ingest and alert
// routing all stalled. Bounded batches hand the connection back between
// chunks; database/sql serves its waiters FIFO, so a pending HTTP request is
// always served before the pruner's next chunk. No sleep and no tunable
// needed: fairness comes from the pool.
//
// var, not const: TestPruneChunksToCompletion shrinks it to exercise the
// chunking loop across several batches without seeding thousands of rows.
// Tests restore it via t.Cleanup; production never assigns to it, so the
// value below is what every non-test caller sees.
var pruneChunkSize = 5000

// PruneChunkSize is exported for the Postgres backend, which has to run the
// same bounded delete against one partition at a time. A function, not a
// var: a `var PruneChunkSize = pruneChunkSize` copies the value once at
// package init, so a test that shrinks pruneChunkSize (TestPruneChunksToCompletion)
// would leave the Postgres side pinned at 5000 and the two backends' bounds
// would drift apart. Reading through the function keeps them identical for
// the lifetime of the process, tests included.
func PruneChunkSize() int { return pruneChunkSize }

// pruneJob is one chunked DELETE Prune runs: a table, the WHERE clause run
// against it, the cutoff below which rows are deleted (zero means "never
// prune, skip this job"), and whether the WHERE carries project_id.
type pruneJob struct {
	table      string
	where      string // with project_id when perProject
	cutoff     time.Time
	perProject bool
}

// pruneJobs is Prune's job list, factored out so the plan-guard test
// (TestPruneChunksUseFullIndex) exercises the exact WHERE clauses Prune runs
// instead of a copy that could drift from the real thing.
//
// Every event table's index starts (org_id, project_id, …): a job with
// perProject true must filter on project_id too, or the chunk's DELETE seeks
// on org_id alone and then walks the whole org's index range looking for
// rows that also match ts — 54s per chunk cold on the test VM, 2ms with
// project_id in the WHERE.
// ping_events is the one exception: its index is (monitor_id, ts) and Prune
// never added a project filter for it (Task 3 covers indexing it).
func pruneJobs(p domain.RetentionPolicy, now time.Time) []pruneJob {
	cut := func(days int) time.Time {
		if days <= 0 {
			return time.Time{}
		}
		return now.Add(-time.Duration(days) * 24 * time.Hour)
	}
	// The "other" (uncategorised) log bucket's cutoff is domain.RetentionPolicy.OtherLogDays:
	// it must outlive every named category, shared with the Postgres backend
	// and the partition-drop ceiling so the rule lives in exactly one place.
	return []pruneJob{
		{"logs", `org_id = ? AND project_id = ? AND category = 'app'    AND ts < ?`, FloorCut(cut(p.AppLogDays), p.ArchiveFloors["app"]), true},
		{"logs", `org_id = ? AND project_id = ? AND category = 'access' AND ts < ?`, FloorCut(cut(p.AccessLogDays), p.ArchiveFloors["access"]), true},
		{"logs", `org_id = ? AND project_id = ? AND category = 'audit'  AND ts < ?`, FloorCut(cut(p.AuditLogDays), p.ArchiveFloors["audit"]), true},
		{"logs", `org_id = ? AND project_id = ? AND category NOT IN ('app','access','audit') AND ts < ?`, cut(p.OtherLogDays()), true},
		{"error_events", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.ErrorsDays), true},
		{"transaction_events", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.TransactionsRawDays), true},
		{"system_metrics", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.MetricsDays), true},
		{"hardware_checks", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.MetricsDays), true},
		{"ping_events", `org_id = ? AND ts < ?`, cut(p.PingsDays), false},
	}
}

// OrgProjectIDs lists the org's projects. Prune runs one chunked DELETE per
// project because every event index starts (org_id, project_id, …): without
// the project the planner can seek on org_id only and each chunk walks the
// org's whole index range (54s per chunk measured on the test VM). Rows can only
// belong to an existing project: there is no project deletion. If one is
// ever added it must delete the project's rows.
//
// Exported for the Postgres backend, which embeds *EventStore but cannot
// reach an unexported method through embedding from another package — it
// loops the same project list around its own per-partition sweep.
func (s *EventStore) OrgProjectIDs(ctx context.Context, org string) ([]string, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `SELECT id FROM projects WHERE org_id = ? ORDER BY id`, org)
	if err != nil {
		return nil, fmt.Errorf("prune: list projects: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Prune deletes one org's rows aged past that org's policy.
//
// Every DELETE below carries an org_id predicate. They did not always: the jobs
// filtered on ts alone while retention.Pruner looped every org and called this
// once per org with *that* org's policy — so on a multi-org instance the
// shortest retention in the system silently applied to everyone, N times a
// pass. p.OrgID is the tenant boundary and is required.
func (s *EventStore) Prune(ctx context.Context, p domain.RetentionPolicy, now time.Time) (int64, error) {
	if p.OrgID == "" {
		return 0, fmt.Errorf("Prune: retention policy carries no OrgID")
	}
	org := string(p.OrgID)
	now = now.UTC()
	var total int64
	cut := func(days int) time.Time {
		if days <= 0 {
			return time.Time{}
		}
		return now.Add(-time.Duration(days) * 24 * time.Hour)
	}

	// Keeping the rollup *current* is metrics.RollupWorker's job — it ticks
	// hourly so the Endpoints page's "Δ vs 7d" column reads fresh aggregates,
	// and it only ever scans a few hours.
	//
	// But we must not delete raw rows the worker never got to: if the app was
	// down while an hour aged past TransactionsRawDays, that hour would be
	// dropped before it was ever aggregated. So immediately before the delete,
	// aggregate exactly the range about to be removed.
	//
	// This one statement is deliberately cross-org: it GROUPs BY org_id and
	// UPSERTs, so aggregating another org's older rows early is idempotent and
	// harmless — that org's own pass recomputes the same totals. Scoping it
	// would buy correctness we already have at the cost of a signature change
	// rippling through eight fakes.
	if cutoff := cut(p.TransactionsRawDays); !cutoff.IsZero() {
		if err := s.RollupTransactionsBetween(ctx, time.Time{}, cutoff); err != nil {
			return total, err
		}
	}

	// Mirrors deleteChunked's own guard: a context already cancelled before
	// the pass starts must report 0 with a nil error, not the raw "context
	// canceled" from the projects lookup below.
	if ctx.Err() != nil {
		return total, nil
	}
	projects, err := s.OrgProjectIDs(ctx, org)
	if err != nil {
		return total, err
	}
	for _, j := range pruneJobs(p, now) {
		if j.cutoff.IsZero() {
			continue
		}
		if !j.perProject {
			n, err := s.deleteChunked(ctx, j.table, j.where, org, j.cutoff.Format(timeFmt))
			total += n
			if err != nil {
				return total, err
			}
			continue
		}
		for _, pid := range projects {
			n, err := s.deleteChunked(ctx, j.table, j.where, org, pid, j.cutoff.Format(timeFmt))
			total += n
			if err != nil {
				return total, err
			}
		}
	}

	// The uptime rollup is keyed on a yyyy-mm-dd day string, not ts, and
	// outlives raw ping_events by design: PingsDays (7) decides how long
	// individual probe results are kept, PingRollupDays (400) how long the
	// 90-day SLA figure can still be computed.
	if d := p.PingRollupDays; d > 0 {
		cutoff := now.AddDate(0, 0, -d).UTC().Format(dayFmt)
		n, err := s.deleteChunked(ctx, "ping_rollup_daily", `org_id = ? AND day < ?`, org, cutoff)
		total += n
		if err != nil {
			return total, err
		}
	}

	// Rollup retention is keyed on hour_bucket, not ts.
	if d := p.TransactionsRollupDays; d > 0 {
		cutoff := now.Add(-time.Duration(d) * 24 * time.Hour).Truncate(time.Hour).Format(hourBucketFmt)
		n, err := s.deleteChunked(ctx, "transaction_rollup_hourly", `org_id = ? AND hour_bucket < ?`, org, cutoff)
		total += n
		if err != nil {
			return total, err
		}
	}

	// The agent audit log always has a retention (15 or 30 days); it holds
	// blobs, so it goes through its own smaller batches.
	n, err := NewMetaStore(s.db).PruneAgentAudit(ctx, p.OrgID,
		now.Add(-time.Duration(p.AgentAuditRetentionDays())*24*time.Hour))
	total += n
	if err != nil {
		return total, err
	}

	return total, nil
}

// Compact runs the instance-wide half of retention: fixed-retention diagnostics
// tables and storage reclamation. None of it is tenant data, so it runs once
// per pass after Prune has been called for every org — inside Prune it meant N
// full-table sweeps and N vacuum passes a night on an N-org instance.
func (s *EventStore) Compact(ctx context.Context, now time.Time) (int64, error) {
	// Shutdown mid-pass is not a failure: report what was deleted and let the
	// next run finish the job.
	if ctx.Err() != nil {
		return 0, nil
	}
	now = now.UTC()
	var total int64

	// Profiling data: fixed 90-day retention, deliberately not configurable
	// (spec D9 — avoids a RetentionPolicy column and config surface for
	// diagnostics data). Included here so these tables cannot silently grow
	// forever the way transaction_events once did.
	//
	// Delegates to the MetaStore methods the profiling feature already
	// defines (PruneRouteTimings / PruneStorageProfiles) instead of
	// re-implementing the SQL and per-column time-format choice here: one
	// source of truth for that formatting, so a future fix to one can't miss
	// the other.
	profCutoff := now.Add(-90 * 24 * time.Hour)
	meta := NewMetaStore(s.db)
	if n, err := meta.PruneRouteTimings(ctx, profCutoff); err != nil {
		return total, err
	} else {
		total += n
	}
	if n, err := meta.PruneStorageProfiles(ctx, profCutoff); err != nil {
		return total, err
	} else {
		total += n
	}

	// Hand freed space back to the OS, then truncate the write-ahead log.
	// Both are engine business: SQLite runs a chunked incremental_vacuum and a
	// WAL checkpoint, Postgres frees space by dropping partitions and has
	// nothing to do. Runs last, after every DELETE in every org's Prune plus
	// the profiling tables above, so the space those deletes just freed is
	// eligible in this same pass.
	dl := s.db.Dialect()
	if err := dl.Reclaim(ctx, s.db.Raw()); err != nil {
		return total, err
	}
	if err := dl.Checkpoint(ctx, s.db.Raw()); err != nil {
		return total, err
	}

	return total, nil
}

// DropExpiredPartitions is a no-op on SQLite: there are no partitions to
// drop. Layer 1 (Prune) already does everything retention needs on this
// engine (spec R1).
func (s *EventStore) DropExpiredPartitions(_ context.Context, _ map[string]int, _ map[string]time.Time, _ time.Time) (int, error) {
	return 0, nil
}

// pruneChunkExecuted, when non-nil, is called once per DELETE statement
// deleteChunked executes — after RowsAffected is known, before the
// short-batch check decides whether to loop again. Nil in production; tests
// set it to count executions and so prove the loop actually bounds each
// DELETE to pruneChunkSize rows rather than doing the work in one statement
// and merely reporting the same total either way.
var pruneChunkExecuted func()

// deleteChunked deletes every row matching where in batches of pruneChunkSize,
// releasing the pooled connection between batches. The bound goes on a
// physical-row-id subquery rather than DELETE ... LIMIT, which SQLite only
// supports with a compile-time option we cannot assume from the driver; the
// dialect supplies the right row id (rowid, ctid).
//
// A cancelled context ends the pass and reports what was deleted so far with a
// nil error: shutdown is not a prune failure, and the next run picks up the
// rest.
func (s *EventStore) deleteChunked(ctx context.Context, table, where string, args ...any) (int64, error) {
	stmt := s.db.Dialect().ChunkedDelete(table, where, pruneChunkSize)

	var total int64
	for {
		if ctx.Err() != nil {
			return total, nil
		}
		res, err := s.db.SQL().ExecContext(ctx, stmt, args...)
		if err != nil {
			return total, fmt.Errorf("prune %s: %w", table, err)
		}
		n, _ := res.RowsAffected()
		total += n
		if pruneChunkExecuted != nil {
			pruneChunkExecuted()
		}
		// A short batch means the last matching row is gone. Testing for this
		// rather than n == 0 saves one round trip per table on every run.
		if n < int64(pruneChunkSize) {
			return total, nil
		}
	}
}

// FloorCut lowers a retention cutoff to an archive floor when the floor is
// earlier: rows the archive has not copied yet stay. A zero floor is no
// floor; a floor after the cutoff changes nothing.
//
// Exported for the Postgres backend, which applies the same archive-floor
// rule to its own per-partition cutoffs.
func FloorCut(cutoff, floor time.Time) time.Time {
	if cutoff.IsZero() || floor.IsZero() || !floor.Before(cutoff) {
		return cutoff
	}
	return floor
}

// vacuumChunkPages bounds one incremental_vacuum statement (≈2 MB at the
// default 4 KB page size) and vacuumMaxChunks bounds the whole pass, so a
// hugely backlogged freelist cannot turn the daily prune back into a long run.
// Together they reclaim up to ~512 MB per pass; the remainder drains on the
// next one.
const (
	vacuumChunkPages = 512
	vacuumMaxChunks  = 256
)
