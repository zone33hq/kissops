// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// partitionParents is kissops_partition_parents() (0035_baseline.sql),
// spelled in Go. DropExpiredPartitions's ceilings map is keyed by exactly
// these names; a parent absent from the map is never dropped.
var partitionParents = []string{
	"error_events", "transaction_events", "system_metrics",
	"hardware_checks", "ping_events",
	"logs_app", "logs_access", "logs_audit", "logs_other",
}

// parseLeaf parses a day-partition leaf name of the form
// "<parent>_YYYYMMDD", where parent is one of the known partitioned parents
// (kissops_partition_parents() in 0035_baseline.sql). It returns ok=false
// for anything else, including the DEFAULT partition ("<parent>_default")
// and a leaf whose day does not parse as a real calendar date — both must
// never be mistaken for a droppable day.
//
// Task 2's Prune uses this to skip querying a leaf whose whole day is still
// inside the retention window. Task 4's DropExpiredPartitions reuses it
// unmodified to decide which leaves are old enough to drop outright.
//
// The longest matching parent wins: a future parent name that is itself a
// prefix of another parent's name (neither collides today) would otherwise
// make the match depend on slice order rather than being well-defined.
func parseLeaf(name string, parents []string) (parent string, day time.Time, ok bool) {
	best := ""
	for _, p := range parents {
		if strings.HasPrefix(name, p+"_") && len(p) > len(best) {
			best = p
		}
	}
	if best == "" {
		return "", time.Time{}, false
	}
	suffix := name[len(best)+1:]
	if len(suffix) != 8 {
		return "", time.Time{}, false
	}
	d, err := time.ParseInLocation("20060102", suffix, time.UTC)
	if err != nil {
		return "", time.Time{}, false
	}
	return best, d, true
}

// leafPartitionsOf walks the inheritance tree to the tables that actually
// hold rows, through conn. It recurses because logs is partitioned twice.
// Shared by leafPartitions (the tenant pool, Prune's sweep) and
// DropExpiredPartitions (the admin pool) so the recursive query is written
// once.
func leafPartitionsOf(ctx context.Context, conn *sqlstore.Conn, parent string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `
		WITH RECURSIVE tree AS (
			SELECT c.oid, c.relname, c.relkind
			  FROM pg_class c
			 WHERE c.relname = ? AND c.relnamespace = current_schema()::regnamespace
			UNION ALL
			SELECT c.oid, c.relname, c.relkind
			  FROM pg_inherits i
			  JOIN pg_class c ON c.oid = i.inhrelid
			  JOIN tree t ON t.oid = i.inhparent
		)
		SELECT relname FROM tree WHERE relkind = 'r' ORDER BY relname`, parent)
	if err != nil {
		return nil, fmt.Errorf("list partitions of %s: %w", parent, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// quoteIdent double-quotes a Postgres identifier, doubling any embedded
// quote. Belt and braces: every name reaching this is one leafPartitionsOf
// returned and parseLeaf already accepted as "<known parent>_YYYYMMDD", so a
// quote can never actually appear — but DROP TABLE is irreversible, and
// building the statement by concatenation deserves the same care as if the
// name came from outside.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// logHold returns the archive floor that must hold back one of the log
// parents before a day of it may drop (spec R8). Non-log parents have no
// hold at all. logs_other carries no category of its own — stray rows of any
// category can land there — so it is held by the earliest of the three
// category floors that are present: the strictest of the three, because a
// day there might belong to any of them.
func logHold(parent string, holds map[string]time.Time) (hold time.Time, held bool) {
	switch parent {
	case "logs_app":
		hold, held = holds["app"]
	case "logs_access":
		hold, held = holds["access"]
	case "logs_audit":
		hold, held = holds["audit"]
	case "logs_other":
		for _, cat := range [...]string{"app", "access", "audit"} {
			if h, ok := holds[cat]; ok && (!held || h.Before(hold)) {
				hold, held = h, true
			}
		}
	}
	return hold, held
}

// beforeLeafDrop, when non-nil, is called with one leaf's name immediately
// before DropExpiredPartitions issues that leaf's DROP TABLE — after the
// catalog listing above has already run. Nil in production. Tests use it to
// drop the same leaf out-of-band at exactly this point, reproducing "another
// process (or the archiver, or a concurrent pass) drops this leaf first"
// deterministically, rather than racing two real passes against each other
// and hoping the timing lines up.
var beforeLeafDrop func(leaf string)

// DropExpiredPartitions is layer 2 of retention (spec R1, R7–R11): whole day
// partitions every org's retention has passed are dropped instead of being
// deleted row by row. The caller (retention.Pruner) computes ceilings and
// holds from every org's policy and archive floors; this method only applies
// them. Runs on the admin pool: DDL, and partitions belong to no tenant.
func (s *EventStore) DropExpiredPartitions(ctx context.Context, ceilings map[string]int, holds map[string]time.Time, now time.Time) (int, error) {
	// Unscoped by design — instance-wide: partitions hold every org's rows; the ceiling already accounts for all of them.
	now = now.UTC()
	var dropped int
	for _, parent := range partitionParents {
		days, ok := ceilings[parent]
		if !ok || days <= 0 {
			continue // no ceiling configured for this parent: never drop it
		}
		// One extra day of margin (R7): a day drops only once its end is at
		// or before now - days - 1, not merely now - days.
		cutoff := now.AddDate(0, 0, -(days + 1))

		leaves, err := leafPartitionsOf(ctx, s.db.Sys(), parent)
		if err != nil {
			return dropped, fmt.Errorf("list partitions of %s: %w", parent, err)
		}
		for _, leaf := range leaves {
			if ctx.Err() != nil {
				return dropped, nil
			}
			// Single-parent list: a leaf only ever parses against the parent
			// whose inheritance tree produced it, same as pruneLeaves. The
			// DEFAULT partition and anything that fails to parse (R10) never
			// reach the checks below.
			_, day, ok := parseLeaf(leaf, []string{parent})
			if !ok {
				continue
			}
			dayEnd := day.AddDate(0, 0, 1)
			if dayEnd.After(cutoff) {
				continue // still inside the retention window
			}
			if hold, held := logHold(parent, holds); held && dayEnd.After(hold) {
				continue // archive has not copied this day yet (R8)
			}
			if parent == "transaction_events" {
				// Never drop unaggregated rows (R9): roll this day up first,
				// and leave the partition in place if that fails.
				if err := s.RollupTransactionsBetween(ctx, day, dayEnd); err != nil {
					slog.Warn("retention: transaction rollup before drop failed, partition kept",
						"partition", leaf, "err", err)
					continue
				}
			}

			if beforeLeafDrop != nil {
				beforeLeafDrop(leaf)
			}

			tx, err := s.db.Sys().BeginTx(ctx, nil)
			if err != nil {
				return dropped, fmt.Errorf("begin drop %s: %w", leaf, err)
			}
			if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
				_ = tx.Rollback()
				return dropped, fmt.Errorf("set lock_timeout for %s: %w", leaf, err)
			}
			// IF EXISTS: the leaf list above was read moments ago, not inside
			// this transaction, so by the time this statement runs something
			// else (another pass, an operator, the race this guards against)
			// may have already dropped it. That must not abort the rest of
			// this pass's drops — count it as dropped anyway: it was on the
			// list we read, and it is gone either way.
			if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS `+quoteIdent(leaf)); err != nil {
				_ = tx.Rollback()
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "55P03" { // lock_not_available
					slog.Warn("retention: partition locked, skipped this pass", "partition", leaf)
					continue // not a failure (R11): the per-org DELETE still covers its rows
				}
				return dropped, fmt.Errorf("drop partition %s: %w", leaf, err)
			}
			if err := tx.Commit(); err != nil {
				return dropped, fmt.Errorf("commit drop %s: %w", leaf, err)
			}
			dropped++
		}
	}
	return dropped, nil
}
