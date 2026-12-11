// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// explainPrefix plans without executing (no ANALYZE) and without values:
// GENERIC_PLAN (Postgres 16+) is what lets a captured statement with $n
// placeholders and no bind values be planned at all (spec 2026-10-06 D5).
// On an older server there is no fallback; explainError below turns the
// server's error into a hint naming the version requirement.
const explainPrefix = "EXPLAIN (GENERIC_PLAN, FORMAT TEXT) "

// explainError wraps err from the EXPLAIN itself. When the error indicates
// the server does not know GENERIC_PLAN — the only case a pre-16 Postgres
// can produce here, since explainPrefix carries no other option — it names
// the version requirement instead of leaving an operator to decode a bare
// syntax-error string. The SQLSTATE a server uses for an unrecognized
// EXPLAIN option is not pinned down across versions (seen as both 42601
// syntax_error and 22023 invalid_parameter_value), so this also falls back
// to a plain substring match on the error text.
func explainError(err error) error {
	if err == nil {
		return nil
	}
	hint := strings.Contains(strings.ToLower(err.Error()), "generic_plan")
	var pgErr *pgconn.PgError
	if !hint && errors.As(err, &pgErr) && (pgErr.Code == "42601" || pgErr.Code == "22023") &&
		strings.Contains(strings.ToLower(pgErr.Message), "generic_plan") {
		hint = true
	}
	if hint {
		return fmt.Errorf("explain: the debug bar's EXPLAIN needs PostgreSQL 16 or newer (GENERIC_PLAN): %w", err)
	}
	return fmt.Errorf("explain: %w", err)
}

// Explainer runs EXPLAIN for the debug bar on the tenant pool, inside a
// read-only transaction under the caller's tenant scope (spec D6): the plan
// includes the RLS policy filter, like the statement it explains.
type Explainer struct{ db *sql.DB }

func NewExplainer(db *sql.DB) *Explainer { return &Explainer{db: db} }

// unwrapper is implemented by a driver.Conn wrapper that sits between
// database/sql and pgx's own stdlib conn (sqlstore's debug-bar recording
// driver) so pgConnFromDriver can see through it.
type unwrapper interface{ Unwrap() driver.Conn }

// pgConnFromDriver walks the wrapper chain database/sql can have in front of
// pgx — [debug recorder] -> rlsConn -> stdlib.Conn — down to pgx's own
// *pgconn.PgConn.
//
// This has to bypass *sql.Tx/*sql.Stmt entirely. GENERIC_PLAN's whole point is
// a statement with $n placeholders and NO bound values, but pgx refuses a $n
// placeholder with no bind value client-side, before anything reaches the
// wire, in both its extended-protocol mode (Parse/Bind, the default) and its
// own simple-protocol mode (QueryExecModeSimpleProtocol, which substitutes a
// literal for every $n it finds). Sending the SQL text through
// QueryExecModeExec instead skips that client-side check, but does not reach
// the server unscathed either: Exec still runs an unnamed Parse/Bind/Execute
// cycle, and the server's own Bind step refuses a $1 with no value supplied
// for it. pgconn.PgConn.Exec is the one pgx entry point that bypasses
// Parse/Bind entirely (Postgres's simple query protocol, no statement
// preparation at all), which is exactly what lets the server see $1 as a
// parameter reference to infer rather than a value to bind.
func pgConnFromDriver(dc driver.Conn) (*pgconn.PgConn, error) {
	for {
		switch c := dc.(type) {
		case *stdlib.Conn:
			return c.Conn().PgConn(), nil
		case *rlsConn:
			dc = c.inner
		default:
			u, ok := dc.(unwrapper)
			if !ok {
				return nil, fmt.Errorf("explain: driver conn %T does not expose a pgx connection", dc)
			}
			dc = u.Unwrap()
		}
	}
}

func (e *Explainer) ExplainQueryPlan(ctx context.Context, query string) ([]string, error) {
	if err := sqlstore.ExplainGuard(query); err != nil {
		return nil, err
	}

	conn, err := e.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("explain: %w", err)
	}
	defer conn.Close()

	// BeginTx, not a raw BEGIN sent later: this is what runs through the RLS
	// driver's ConnBeginTx hook (rlsConn.scope), which sets app.org_id on
	// THIS connection from ctx before anything else runs on it (rlsdriver.go).
	// The plan this produces therefore carries the same policy filter the
	// caller's own statement would (spec D6).
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("explain: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // read-only, always rolled back

	var out []string
	err = conn.Raw(func(driverConn any) error {
		dc, ok := driverConn.(driver.Conn)
		if !ok {
			return fmt.Errorf("explain: unexpected driver conn type %T", driverConn)
		}
		pgConn, err := pgConnFromDriver(dc)
		if err != nil {
			return err
		}
		// Postgres is already inside the READ ONLY transaction BeginTx just
		// started on this connection — that is session state, not something
		// scoped to the *sql.Tx Go object above — so this runs inside it.
		results, err := pgConn.Exec(ctx, explainPrefix+query).ReadAll()
		if err != nil {
			return explainError(err)
		}
		for _, r := range results {
			if r.Err != nil {
				return explainError(r.Err)
			}
			for _, row := range r.Rows {
				if len(row) > 0 {
					out = append(out, string(row[0]))
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
