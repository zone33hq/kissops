// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package postgres is the Postgres engine for the storage ports.
//
// It supplies a Dialect and a migration set and otherwise reuses the query code
// in internal/storage/sqlstore. Where Postgres earns something the shared code
// cannot express — COPY ingest, partition-drop retention, DISTINCT ON — the
// store type here embeds the shared one and overrides that method.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// Dialect is the Postgres spelling of the handful of constructs that differ
// from SQLite. Everything not listed here is byte-identical between the two,
// which is why this file is short.
type Dialect struct{}

func (Dialect) Name() string { return "postgres" }

// Rebind numbers the `?` placeholders the shared query code is written with.
func (Dialect) Rebind(q string) string { return sqlstore.RebindNumbered(q) }

// Greatest and Least: MAX/MIN are aggregates in Postgres, not scalars.
func (Dialect) Greatest(a, b string) string { return "GREATEST(" + a + ", " + b + ")" }
func (Dialect) Least(a, b string) string    { return "LEAST(" + a + ", " + b + ")" }

// InsertIgnore: no OR IGNORE prefix; the same thing is a suffix here. The
// conflict target is left off deliberately — DO NOTHING with no target covers
// every unique constraint on the table, which is what OR IGNORE does.
func (Dialect) InsertIgnore(table string) (string, string) {
	return "INSERT INTO " + table, " ON CONFLICT DO NOTHING"
}

// EpochSeconds mirrors strftime('%s', col). The cast is explicit because
// extract() returns numeric and the callers divide it into integer buckets.
func (Dialect) EpochSeconds(col string) string {
	return "EXTRACT(EPOCH FROM (" + col + ")::timestamptz)"
}

// NextProjectDSN draws from the sequence the baseline creates, not from
// MAX(dsn_id). The MAX form is a tenant-path read, so RLS scopes it to the
// caller's own org: org number two would compute the same dsn_id as org number
// one and collide on idx_projects_dsn_id, which is unique install-wide. The
// practical symptom was that no organisation after the first could create its
// first project. A sequence belongs to no tenant and is concurrency-safe
// besides, which the MAX form never was on a 25-connection pool.
func (Dialect) NextProjectDSN() string { return "nextval('projects_dsn_id_seq')" }

// EventConflictTarget: the event tables are partitioned by day on ts, and a
// partitioned table's primary key must contain the partition key — so the
// unique constraint that actually exists is (ts, id).
func (Dialect) EventConflictTarget() string { return "ts, id" }

// DayPrefix and HourBucket work on the TEXT timestamp columns the shared schema
// uses. Both cast to timestamptz first so the result is a real truncation
// rather than string surgery that would break the moment the stored width
// changed again.
func (Dialect) DayPrefix(col string) string {
	return "to_char((" + col + ")::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
}

func (Dialect) HourBucket(col string) string {
	return `to_char(date_trunc('hour', (` + col + `)::timestamptz) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:00:00"Z"')`
}

// ChunkedDelete bounds a DELETE to n rows. ctid is the physical row id, unique
// within a heap — which is why this must run against a concrete table and, once
// the growth tables are partitioned, against a concrete partition rather than
// the parent.
func (Dialect) ChunkedDelete(table, where string, n int) string {
	return fmt.Sprintf(
		`DELETE FROM %s WHERE ctid IN (SELECT ctid FROM %s WHERE %s LIMIT %d)`,
		table, table, where, n)
}

// IsUniqueViolation reads the SQLSTATE rather than the message. 23505 is
// unique_violation.
func (Dialect) IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Reclaim is a no-op. Postgres returns space by dropping partitions, and a
// manual VACUUM here would fight autovacuum for no benefit.
func (Dialect) Reclaim(context.Context, *sql.DB) error { return nil }

// Checkpoint is a no-op: there is no client-triggerable WAL truncation, and the
// server manages checkpoints on its own schedule.
func (Dialect) Checkpoint(context.Context, *sql.DB) error { return nil }

var _ sqlstore.Dialect = Dialect{}
