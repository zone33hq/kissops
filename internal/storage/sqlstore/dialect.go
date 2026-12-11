// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"sync"
)

// Dialect covers the handful of places where SQLite and Postgres genuinely
// disagree. It is deliberately small: the schema and the SQL in this package
// were written portable, so out of ~6,700 lines only about ten statements need
// anything here.
//
// Anything engine-specific that is NOT expressible as a rewrite of one
// statement — COPY ingest, partitioned retention — is not a Dialect method. It
// is a method override on the engine's own store type.
type Dialect interface {
	// Name is "sqlite" or "postgres". Surfaced on StorageProfile.Engine.
	Name() string

	// Rebind converts the `?` placeholders used throughout this package into
	// whatever the driver wants. SQLite takes `?` and returns the query
	// untouched; Postgres numbers them $1, $2, …
	Rebind(query string) string

	// Greatest and Least wrap the two-argument scalar comparison. SQLite spells
	// it MAX(a,b)/MIN(a,b); in Postgres those names are aggregates and the
	// scalar forms are GREATEST/LEAST.
	Greatest(a, b string) string
	Least(a, b string) string

	// InsertIgnore is the "insert unless it is already there" prefix.
	// SQLite: INSERT OR IGNORE INTO t. Postgres has no such prefix — it uses
	// ON CONFLICT DO NOTHING as a suffix, so the two are returned together.
	InsertIgnore(table string) (prefix, suffix string)

	// EpochSeconds renders col as a Unix timestamp, for bucketing arithmetic.
	EpochSeconds(col string) string

	// NextProjectDSN renders the value expression for projects.dsn_id.
	//
	// It is a dialect method because the obvious portable spelling is wrong on
	// one engine. `(SELECT COALESCE(MAX(dsn_id), 0) + 1 FROM projects)` is a
	// tenant-path read: under row-level security it sees only the caller's own
	// org, so the second organisation on an install computes the same number
	// the first one did and collides on the install-wide unique index. Postgres
	// therefore draws from a sequence, which belongs to no tenant.
	NextProjectDSN() string

	// EventConflictTarget is the column list identifying a duplicate event.
	// A partitioned table's primary key has to contain the partition key, so
	// on Postgres the identity of a transaction or error event is (ts, id)
	// rather than id alone — and ON CONFLICT must name exactly the constraint
	// that exists, or it fails with 42P10.
	EventConflictTarget() string

	// DayPrefix renders the yyyy-mm-dd prefix of a timestamp column.
	DayPrefix(col string) string

	// HourBucket renders a timestamp column floored to the hour, in the same
	// ISO-8601 spelling hourBucketFmt writes from Go.
	HourBucket(col string) string

	// ChunkedDelete bounds a DELETE to n rows. SQLite's DELETE … LIMIT needs a
	// compile-time option we cannot assume, so both engines go through a
	// physical-row-id subquery: rowid on SQLite, ctid on Postgres.
	ChunkedDelete(table, where string, n int) string

	// IsUniqueViolation classifies a driver error as a unique-constraint
	// violation. modernc/sqlite only exposes it in the message text; Postgres
	// has SQLSTATE 23505.
	IsUniqueViolation(err error) bool

	// Reclaim hands freed pages back to the OS after a large delete. SQLite
	// runs incremental_vacuum; Postgres frees space by dropping partitions and
	// has nothing to do here.
	Reclaim(ctx context.Context, db *sql.DB) error

	// Checkpoint truncates the write-ahead log. SQLite only.
	Checkpoint(ctx context.Context, db *sql.DB) error
}

// rebindCache memoises Rebind. The queries in this package are compile-time
// constants, so the set is small, bounded, and hit on every call.
var rebindCache sync.Map // string -> string

// RebindNumbered is exported for the Postgres dialect, which lives in another
// package but wants exactly this rewriting.
func RebindNumbered(query string) string { return rebindNumbered(query) }

// rebindNumbered rewrites `?` placeholders to $1, $2, … It is written for the
// SQL in this package: constant query text with no string literals containing
// a question mark. It skips over single-quoted literals anyway, so a future
// `LIKE '%?%'` cannot silently corrupt the numbering.
func rebindNumbered(query string) string {
	if v, ok := rebindCache.Load(query); ok {
		return v.(string)
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	n := 0
	inQuote := false
	for i := 0; i < len(query); i++ {
		c := query[i]
		switch {
		case c == '\'':
			// '' inside a literal is an escaped quote, not a terminator.
			if inQuote && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteString("''")
				i++
				continue
			}
			inQuote = !inQuote
			b.WriteByte(c)
		case c == '?' && !inQuote:
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		default:
			b.WriteByte(c)
		}
	}
	out := b.String()
	rebindCache.Store(query, out)
	return out
}
