// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// EventStore is the shared store with the parts Postgres does differently.
//
// Embedding rather than reimplementing: every method not named here is the
// shared one, so the two engines cannot drift on the ~40 that have nothing to
// gain from a rewrite.
type EventStore struct {
	*sqlstore.EventStore
	db *sqlstore.DB
}

func NewEventStore(db *sqlstore.DB) *EventStore {
	return &EventStore{EventStore: sqlstore.NewEventStore(db), db: db}
}

// Prune deletes one org's expired rows, per partition.
//
// The shared implementation bounds each DELETE with a ctid subquery. On a
// partitioned table that is not merely slower, it is wrong: ctid is the
// physical row address within one heap, so a ctid collected from partition A
// also matches an unrelated row in partition B, and
//
//	DELETE FROM logs WHERE ctid IN (SELECT ctid FROM logs WHERE ...)
//
// would delete rows that do not match the predicate at all. Every DELETE here
// therefore names a leaf partition, where ctid means what it says.
//
// Retention stays row-based rather than dropping partitions because retention
// is per-org and a partition holds every org's rows for that day. Dropping is
// the instance-wide job — see PartitionMaintainer — and it can only drop below
// the longest retention any tenant has configured. Row deletes cover the gap
// between one org's cutoff and that floor.
//
// Every per-category log job is floored exactly like the SQLite path
// (sqlstore.FloorCut): when the archive is enabled, ArchiveFloors["<cat>"]
// caps how far back that category's delete may reach, so a row is never
// removed before the archive has had a chance to copy it. Before this, the
// floor was read only on SQLite — on Postgres with the archive enabled, logs
// could be deleted ahead of the archive copying them.
func (s *EventStore) Prune(ctx context.Context, p domain.RetentionPolicy, now time.Time) (int64, error) {
	if p.OrgID == "" {
		return 0, fmt.Errorf("Prune: retention policy carries no OrgID")
	}
	org := string(p.OrgID)
	now = now.UTC()
	cut := func(days int) time.Time {
		if days <= 0 {
			return time.Time{}
		}
		return now.Add(-time.Duration(days) * 24 * time.Hour)
	}

	// Same guarantee as the shared path: nothing is deleted that was never
	// aggregated. Cross-org and idempotent, so it runs on the privileged pool.
	if cutoff := cut(p.TransactionsRawDays); !cutoff.IsZero() {
		if err := s.RollupTransactionsBetween(ctx, time.Time{}, cutoff); err != nil {
			return 0, err
		}
	}

	// logs_other (uncategorised rows land in the LIST partition's DEFAULT
	// leaf, which Postgres itself routes to without a category predicate)
	// uses domain.RetentionPolicy.OtherLogDays, the same rule sqlstore's
	// pruneJobs uses on SQLite — one definition for both backends.
	type job struct {
		parent     string // the partitioned table whose leaves we sweep
		where      string // with project_id when perProject
		cutoff     time.Time
		perProject bool
	}
	jobs := []job{
		// logs is partitioned by category first, so each category's leaves are
		// swept under its own cutoff and the category predicate is implicit.
		{"logs_app", `org_id = ? AND project_id = ? AND ts < ?`, sqlstore.FloorCut(cut(p.AppLogDays), p.ArchiveFloors["app"]), true},
		{"logs_access", `org_id = ? AND project_id = ? AND ts < ?`, sqlstore.FloorCut(cut(p.AccessLogDays), p.ArchiveFloors["access"]), true},
		{"logs_audit", `org_id = ? AND project_id = ? AND ts < ?`, sqlstore.FloorCut(cut(p.AuditLogDays), p.ArchiveFloors["audit"]), true},
		// No archive floor here — matches sqlstore's uncategorised job, which
		// is never held by a category floor either.
		{"logs_other", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.OtherLogDays()), true},
		{"error_events", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.ErrorsDays), true},
		{"transaction_events", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.TransactionsRawDays), true},
		{"system_metrics", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.MetricsDays), true},
		{"hardware_checks", `org_id = ? AND project_id = ? AND ts < ?`, cut(p.MetricsDays), true},
		// ping_events is not scoped by project (its index is (monitor_id, ts);
		// Task 3 covers indexing it by org).
		{"ping_events", `org_id = ? AND ts < ?`, cut(p.PingsDays), false},
	}

	// OrgProjectIDs is sqlstore's helper (exported for this package, which
	// cannot reach an unexported method through embedding): every per-project
	// job loops it instead of naming one project. An org with no projects
	// yet just runs no per-project jobs this pass — not an error.
	projects, err := s.OrgProjectIDs(ctx, org)
	if err != nil {
		return 0, err
	}

	// leavesCache lists each parent's leaf partitions at most once per Prune
	// call: without it, a perProject job queried the catalog again for every
	// project, re-running the same pg_inherits walk N times over for an N-
	// project org. The parent's leaves do not change between one project's
	// job and the next within this one call, so the first lookup is reused.
	leavesCache := map[string][]string{}
	leavesOf := func(parent string) ([]string, error) {
		if leaves, ok := leavesCache[parent]; ok {
			return leaves, nil
		}
		leaves, err := s.leafPartitions(ctx, parent)
		if err != nil {
			return nil, err
		}
		leavesCache[parent] = leaves
		return leaves, nil
	}

	var total int64
	for _, j := range jobs {
		if j.cutoff.IsZero() {
			continue
		}
		leaves, err := leavesOf(j.parent)
		if err != nil {
			return total, err
		}
		if !j.perProject {
			n, err := s.pruneLeaves(ctx, leaves, j.parent, j.where, j.cutoff, org, j.cutoff.Format(sqlstore.TimeFmt))
			total += n
			if err != nil {
				return total, err
			}
			continue
		}
		for _, pid := range projects {
			n, err := s.pruneLeaves(ctx, leaves, j.parent, j.where, j.cutoff, org, pid, j.cutoff.Format(sqlstore.TimeFmt))
			total += n
			if err != nil {
				return total, err
			}
		}
	}

	// ping_rollup_daily is not partitioned either — it is bounded by monitor
	// count times retention, not by event volume — and it outlives raw
	// ping_events on purpose: PingsDays bounds individual probe results,
	// PingRollupDays bounds how far back the SLA figure can be computed.
	if d := p.PingRollupDays; d > 0 {
		cutoff := now.AddDate(0, 0, -d).Format(sqlstore.DayFmt)
		n, err := s.deleteChunkedIn(ctx, "ping_rollup_daily",
			`org_id = ? AND day < ?`, org, cutoff)
		total += n
		if err != nil {
			return total, err
		}
	}

	// transaction_rollup_hourly is not partitioned — it is bounded by tenant
	// count, not event volume — so the shared unpartitioned path is right.
	if d := p.TransactionsRollupDays; d > 0 {
		cutoff := now.Add(-time.Duration(d) * 24 * time.Hour).
			Truncate(time.Hour).Format(sqlstore.HourBucketFmt)
		n, err := s.deleteChunkedIn(ctx, "transaction_rollup_hourly",
			`org_id = ? AND hour_bucket < ?`, org, cutoff)
		total += n
		if err != nil {
			return total, err
		}
	}

	// agent_audit is not partitioned either, so the shared batched delete is
	// right here too.
	n, err := sqlstore.NewMetaStore(s.db).PruneAgentAudit(ctx, p.OrgID,
		now.Add(-time.Duration(p.AgentAuditRetentionDays())*24*time.Hour))
	total += n
	if err != nil {
		return total, err
	}
	return total, nil
}

// pruneLeaves sweeps every leaf partition of parent, given leaves — the
// caller lists them (leavesOf in Prune, cached per parent across every
// project's job) rather than this method re-querying the catalog on every
// call. A leaf whose whole range is already past the cutoff still gets swept
// rather than dropped, because the partition holds other tenants' rows too.
//
// A leaf whose name parses as "<parent>_YYYYMMDD" and whose day starts at or
// after cutoff holds nothing this job would delete — the whole day is still
// inside the retention window — so it is skipped without a query. Once an
// instance has been running for a while, most parents carry far more history
// than the maintainer's own lookahead window (PartitionMaintainer provisions
// only 7 days ahead and 1 behind); skipping the young ones turns a sweep of
// every leaf that exists into just the handful of days actually old enough
// to matter. A leaf that does not parse this way (the DEFAULT leaf,
// "<parent>_default") is always swept: stragglers of any age can land there.
func (s *EventStore) pruneLeaves(ctx context.Context, leaves []string, parent, where string, cutoff time.Time, args ...any) (int64, error) {
	var total int64
	for _, leaf := range leaves {
		if ctx.Err() != nil {
			return total, nil
		}
		if _, day, ok := parseLeaf(leaf, []string{parent}); ok && !day.Before(cutoff) {
			continue
		}
		n, err := s.deleteChunkedIn(ctx, leaf, where, args...)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// leafPartitions walks the inheritance tree to the tables that actually hold
// rows, on the tenant pool. It recurses because logs is partitioned twice.
// DropExpiredPartitions (drop.go) needs the same walk on the admin pool, so
// the query itself lives in the shared leafPartitionsOf rather than here.
func (s *EventStore) leafPartitions(ctx context.Context, parent string) ([]string, error) {
	return leafPartitionsOf(ctx, s.db.SQL(), parent)
}

// deleteChunkedIn is the shared chunked delete pointed at one concrete table.
func (s *EventStore) deleteChunkedIn(ctx context.Context, table, where string, args ...any) (int64, error) {
	chunkSize := sqlstore.PruneChunkSize()
	stmt := Dialect{}.ChunkedDelete(table, where, chunkSize)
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
		if n < int64(chunkSize) {
			return total, nil
		}
	}
}

var _ domain.EventStore = (*EventStore)(nil)
