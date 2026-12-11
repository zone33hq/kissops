// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
)

// SQLiteDialect is the self-hosted engine. It is the identity dialect: this
// package's SQL was written in SQLite's spelling, so almost every method here
// returns its input unchanged.
type SQLiteDialect struct{}

func (SQLiteDialect) Name() string { return "sqlite" }

// Rebind is the identity: SQLite takes `?` directly.
func (SQLiteDialect) Rebind(q string) string { return q }

func (SQLiteDialect) Greatest(a, b string) string { return "MAX(" + a + ", " + b + ")" }
func (SQLiteDialect) Least(a, b string) string    { return "MIN(" + a + ", " + b + ")" }

func (SQLiteDialect) InsertIgnore(table string) (string, string) {
	return "INSERT OR IGNORE INTO " + table, ""
}

func (SQLiteDialect) EpochSeconds(col string) string { return "strftime('%s', " + col + ")" }

// EventConflictTarget: SQLite is unpartitioned, so id alone is the key.
// NextProjectDSN keeps the MAX()+1 form. There is no row-level security here
// to narrow it, so it really does see every project, and the pool is capped at
// one connection so two creates cannot race for the same number.
func (SQLiteDialect) NextProjectDSN() string {
	return "(SELECT COALESCE(MAX(dsn_id), 0) + 1 FROM projects)"
}

func (SQLiteDialect) EventConflictTarget() string { return "id" }
func (SQLiteDialect) DayPrefix(col string) string { return "substr(" + col + ", 1, 10)" }

func (SQLiteDialect) HourBucket(col string) string {
	return "strftime('%Y-%m-%dT%H:00:00Z', " + col + ")"
}

func (SQLiteDialect) ChunkedDelete(table, where string, n int) string {
	return fmt.Sprintf(
		`DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s WHERE %s LIMIT %d)`,
		table, table, where, n)
}

// IsUniqueViolation matches on the message: modernc.org/sqlite surfaces a
// unique-constraint failure as a generic constraint error with no code we can
// switch on.
func (SQLiteDialect) IsUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE")
}

// Reclaim hands freed pages back to the OS. Chunked because
// incremental_vacuum(N) is one statement on the single connection, and looped
// because a fixed budget could not keep up with a day's churn: the test
// instance sat on a ~100 MB freelist that would have taken weeks to drain.
func (SQLiteDialect) Reclaim(ctx context.Context, db *sql.DB) error {
	prev := int64(-1)
	for i := 0; i < vacuumMaxChunks; i++ {
		if ctx.Err() != nil {
			return nil
		}
		var free int64
		if err := db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
			return fmt.Errorf("freelist_count: %w", err)
		}
		// Under one chunk there is nothing worth another statement. No progress
		// means auto_vacuum is NONE on this file — a database created before we
		// started setting INCREMENTAL, which needs the one-off VACUUM from the
		// storage-bounds runbook — and looping would spin for nothing.
		if free < vacuumChunkPages || (prev >= 0 && free >= prev) {
			return nil
		}
		prev = free
		if _, err := db.ExecContext(ctx,
			fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, vacuumChunkPages)); err != nil {
			return fmt.Errorf("incremental_vacuum: %w", err)
		}
	}
	return nil
}

// Checkpoint truncates the WAL. Nothing else in the codebase ever does, so it
// only ever grows: 201 MB on the test instance against a 4 MB autocheckpoint
// threshold, because a passive checkpoint copies pages back into the database
// but never resets the file. Best-effort — TRUNCATE returns SQLITE_BUSY
// whenever a reader is mid-transaction, which is normal.
func (SQLiteDialect) Checkpoint(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		slog.Warn("prune: wal checkpoint failed, normal under read contention", "err", err)
	}
	return nil
}

var _ Dialect = SQLiteDialect{}
