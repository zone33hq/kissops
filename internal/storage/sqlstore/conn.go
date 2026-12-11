// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
)

// Conn is what every store in this package runs its statements through. It
// wraps *sql.DB and does two things on the way past:
//
//   - rebinds placeholders, so the query text can stay in this package's `?`
//     spelling regardless of engine;
//   - carries the Dialect, so a store method can ask for the engine's spelling
//     of the few constructs that differ.
//
// This is the seam that keeps the port cheap. There are ~160 call sites of the
// form s.db.SQL().QueryContext(...); wrapping the handle means none of them had
// to change, and it leaves one place to add per-statement behaviour later —
// which is exactly where the Postgres tenant scope gets set.
type Conn struct {
	db *sql.DB
	d  Dialect
}

// Dialect exposes the engine's spelling for the statements that differ.
func (c *Conn) Dialect() Dialect { return c.d }

// Raw is the unwrapped pool. Reserved for engine-specific code that has to
// bypass rebinding — the Postgres COPY path, and the dialect's own maintenance
// statements, which are written in the engine's spelling already.
func (c *Conn) Raw() *sql.DB { return c.db }

func (c *Conn) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return c.db.ExecContext(ctx, c.d.Rebind(q), args...)
}

func (c *Conn) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return c.db.QueryContext(ctx, c.d.Rebind(q), args...)
}

func (c *Conn) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return c.db.QueryRowContext(ctx, c.d.Rebind(q), args...)
}

func (c *Conn) BeginTx(ctx context.Context, opts *sql.TxOptions) (*Tx, error) {
	tx, err := c.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Tx{tx: tx, d: c.d}, nil
}

// Tx is the transaction counterpart of Conn: same rebinding, same dialect.
type Tx struct {
	tx *sql.Tx
	d  Dialect
}

func (t *Tx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(ctx, t.d.Rebind(q), args...)
}

func (t *Tx) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return t.tx.QueryContext(ctx, t.d.Rebind(q), args...)
}

func (t *Tx) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return t.tx.QueryRowContext(ctx, t.d.Rebind(q), args...)
}

// PrepareContext rebinds once, at prepare time; the returned *sql.Stmt is then
// used directly. The batch-insert paths (logs, metrics, transactions, backups,
// route timings) all go through here.
func (t *Tx) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return t.tx.PrepareContext(ctx, t.d.Rebind(q))
}

func (t *Tx) Commit() error   { return t.tx.Commit() }
func (t *Tx) Rollback() error { return t.tx.Rollback() }

// querier is satisfied by both *Conn and *Tx, for helpers that must work
// inside or outside a transaction.
type querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

var (
	_ querier = (*Conn)(nil)
	_ querier = (*Tx)(nil)
)
