// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"time"

	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// PartitionMaintainer keeps day partitions provisioned ahead of ingest.
//
// A missing partition is not a lost row — every range parent has a DEFAULT
// partition to catch strays — but the default is a table retention cannot drop
// cheaply, so letting ingest fall into it defeats the point of partitioning.
// Hence: run often, provision far ahead, and treat a growing default as the
// alarm it is.
type PartitionMaintainer struct {
	db     *sqlstore.DB
	period time.Duration
	// ahead is how many days of partitions to keep provisioned. A week, because
	// the cost of an unnecessary empty partition is nil and the cost of running
	// out is telemetry piling into the default.
	ahead int
}

func NewPartitionMaintainer(db *sqlstore.DB, period time.Duration) *PartitionMaintainer {
	if period <= 0 {
		period = time.Hour
	}
	return &PartitionMaintainer{db: db, period: period, ahead: 7}
}

// Run provisions immediately, then on every tick. The immediate pass matters:
// a restart after a long outage should not wait an hour to catch up.
func (m *PartitionMaintainer) Run(ctx context.Context) {
	m.tick(ctx)
	t := time.NewTicker(m.period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.tick(ctx)
		}
	}
}

func (m *PartitionMaintainer) tick(ctx context.Context) {
	// The heartbeat is what the maintenance alert and the Health panel read:
	// an ensure error, or rows in a
	// default partition, is a stall.
	var ensureErr error
	var made int
	var defaultRows int64
	defer func() {
		selfstat.Beat("partitions", ensureErr, map[string]int64{
			"created":      int64(made),
			"default_rows": defaultRows,
			"period_ms":    m.period.Milliseconds(),
		})
	}()
	// Unscoped by design — instance-wide: a partition holds every tenant's rows
	// for one day, so it belongs to none of them, and creating one is DDL.
	ctx = tenant.AsSystem(ctx)
	made, ensureErr = m.Ensure(ctx)
	if ensureErr != nil {
		slog.Warn("partitions: ensure failed, strays caught by the default partition", "err", ensureErr)
		return
	}
	if made > 0 {
		log.Printf("partitions: created %d", made)
	}
	if n, err := m.defaultPartitionRows(ctx); err != nil {
		// Not fatal — this is a diagnostic, not the job.
		slog.Warn("partitions: default-partition check failed", "err", err)
	} else if n > 0 {
		defaultRows = n
		slog.Error("partitions: rows landing in the default partition, retention cannot drop them by range", "rows", n)
	}
}

// Ensure creates any missing day partition and returns how many it made.
//
// Unscoped by design — instance-wide: partitions are not tenant data, and
// creating one is DDL the tenant role has no privilege for.
func (m *PartitionMaintainer) Ensure(ctx context.Context) (int, error) {
	var made int
	// The date arithmetic and the naming live in SQL so there is one definition
	// of what a partition is called and where its bounds fall.
	if err := m.db.Sys().QueryRowContext(ctx,
		`SELECT kissops_ensure_partitions(?, 1)`, m.ahead).Scan(&made); err != nil {
		return 0, fmt.Errorf("kissops_ensure_partitions: %w", err)
	}
	return made, nil
}

// Unscoped by design — instance-wide: this counts every tenant's stray rows,
// because the question it answers is whether provisioning is keeping up, which
// is an instance-level fact.
//
// defaultPartitionRows counts what has landed in the DEFAULT partitions. It
// should be zero; anything else means rows arrived outside the provisioned
// window and retention will have to delete them row by row.
func (m *PartitionMaintainer) defaultPartitionRows(ctx context.Context) (int64, error) {
	rows, err := m.db.Sys().QueryContext(ctx, `
		SELECT c.relname
		  FROM pg_class c
		  JOIN pg_inherits i ON i.inhrelid = c.oid
		 WHERE c.relnamespace = current_schema()::regnamespace
		   AND c.relkind = 'r'
		   AND c.relname LIKE '%\_default'`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
		names = append(names, n)
	}
	rows.Close() // also deferred; closed early, before the per-partition queries below
	if err := rows.Err(); err != nil {
		return 0, err
	}

	var total int64
	for _, n := range names {
		var c int64
		// Identifier comes from the catalog, not from user input.
		if err := m.db.Sys().QueryRowContext(ctx,
			`SELECT count(*) FROM `+n).Scan(&c); err != nil {
			return total, err
		}
		total += c
	}
	return total, nil
}
