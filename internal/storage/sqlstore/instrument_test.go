// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/debugbar"
)

// openInstrumented gives each test its own in-memory DB with capture enabled.
func openInstrumented(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), ":memory:", WithQueryRecorder())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// recCtx returns a context carrying a fresh recorder.
func recCtx() (context.Context, *debugbar.Recorder) {
	r := debugbar.NewRecorder(0)
	return debugbar.WithRecorder(context.Background(), r), r
}

func TestInstrumentRecordsQueryWithRowCount(t *testing.T) {
	db := openInstrumented(t)
	ctx, rec := recCtx()

	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE t (id INTEGER, name TEXT)`); err != nil {
		t.Fatalf("create: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO t VALUES (?, ?)`, i, "x"); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	rows, err := db.SQL().QueryContext(ctx, `SELECT id, name FROM t`)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	for rows.Next() {
	}
	rows.Close()

	c := rec.Finish("GET", "/x", 200)
	var sel *debugbar.Query
	for i := range c.Queries {
		if strings.HasPrefix(c.Queries[i].Norm, "SELECT id, name") {
			sel = &c.Queries[i]
		}
	}
	if sel == nil {
		t.Fatalf("SELECT not recorded; captured: %+v", c.Queries)
	}
	if sel.Rows != 3 {
		t.Errorf("Rows = %d, want 3", sel.Rows)
	}
	if sel.Dur <= 0 {
		t.Errorf("Dur = %v, want > 0", sel.Dur)
	}
}

// TestInstrumentExecRecordsMinusOneRows: "rows scanned" is meaningless for a
// write, and 0 would read as "returned nothing" rather than "not applicable".
func TestInstrumentExecRecordsMinusOneRows(t *testing.T) {
	db := openInstrumented(t)
	ctx, rec := recCtx()

	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatalf("create: %v", err)
	}
	c := rec.Finish("GET", "/x", 200)
	if len(c.Queries) == 0 {
		t.Fatal("CREATE TABLE was not recorded")
	}
	if c.Queries[0].Rows != -1 {
		t.Errorf("Rows = %d, want -1 for an Exec", c.Queries[0].Rows)
	}
}

func TestInstrumentRecordsErrors(t *testing.T) {
	db := openInstrumented(t)
	ctx, rec := recCtx()

	if _, err := db.SQL().QueryContext(ctx, `SELECT * FROM does_not_exist`); err == nil {
		t.Fatal("expected an error from the bad query")
	}
	c := rec.Finish("GET", "/x", 200)
	if len(c.Queries) == 0 {
		t.Fatal("failing query was not recorded")
	}
	if c.Queries[0].Err == "" {
		t.Errorf("Err is empty, want the driver error text")
	}
}

// TestInstrumentColumnTypesSurvive pins the five optional RowsColumnType*
// interfaces (spec §3). A wrapper implementing only driver.Rows breaks
// ColumnTypes() with no compile error and no runtime error — this assertion is
// the only thing that would catch it.
func TestInstrumentColumnTypesSurvive(t *testing.T) {
	db := openInstrumented(t)
	ctx, _ := recCtx()

	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE t (id INTEGER, name TEXT)`); err != nil {
		t.Fatalf("create: %v", err)
	}
	// A row must exist before querying: modernc.org/sqlite's ColumnTypeScanType
	// reads the *runtime* SQLite column type (sqlite3_column_type), which is
	// SQLITE_NULL — and so reports a literal nil reflect.Type — until a row has
	// actually been produced. Verified independently against the plain,
	// unwrapped "sqlite" driver: querying this same empty table returns a nil
	// ScanType with no wrapper involved at all, so an empty table would make
	// this assertion fail regardless of how correct the wrapper is.
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO t VALUES (1, 'x')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	rows, err := db.SQL().QueryContext(ctx, `SELECT id, name FROM t`)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	defer rows.Close()

	types, err := rows.ColumnTypes()
	if err != nil {
		t.Fatalf("ColumnTypes: %v", err)
	}
	if len(types) != 2 {
		t.Fatalf("got %d column types, want 2", len(types))
	}
	for _, ct := range types {
		if ct.DatabaseTypeName() == "" {
			t.Errorf("column %q has an empty DatabaseTypeName — optional driver.Rows interfaces are not forwarded", ct.Name())
		}
		if ct.ScanType() == nil {
			t.Errorf("column %q has a nil ScanType", ct.Name())
		}
	}
}

func TestInstrumentCapturesTransactionStatements(t *testing.T) {
	db := openInstrumented(t)
	ctx, rec := recCtx()

	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatalf("create: %v", err)
	}
	tx, err := db.SQL().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO t VALUES (?)`, 1); err != nil {
		t.Fatalf("tx insert: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	c := rec.Finish("GET", "/x", 200)
	var found bool
	for _, q := range c.Queries {
		if strings.HasPrefix(q.Norm, "INSERT INTO t") {
			found = true
		}
	}
	if !found {
		t.Errorf("statement inside a transaction was not captured; got %+v", c.Queries)
	}
}

// TestInstrumentAttributesCaller: the value of the whole feature is knowing
// *where* the N+1 loop lives, not just that it exists.
func TestInstrumentAttributesCaller(t *testing.T) {
	db := openInstrumented(t)
	ctx, rec := recCtx()

	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatalf("create: %v", err)
	}
	c := rec.Finish("GET", "/x", 200)
	got := c.Queries[0].Caller
	if !strings.HasPrefix(got, "instrument_test.go:") {
		t.Errorf("Caller = %q, want a instrument_test.go:NN frame (not database/sql, not instrument.go)", got)
	}
}

// TestInstrumentWithoutRecorderIsSilent: background workers pass
// context.Background(); they must run normally and record nothing.
func TestInstrumentWithoutRecorderIsSilent(t *testing.T) {
	db := openInstrumented(t)
	if _, err := db.SQL().ExecContext(context.Background(), `CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatalf("exec without recorder failed: %v", err)
	}
}

// TestOpenWithoutOptionIsUninstrumented pins that the default path is
// untouched: no option, no wrapper, no cost.
func TestOpenWithoutOptionIsUninstrumented(t *testing.T) {
	db, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	ctx, rec := recCtx()
	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := len(rec.Finish("GET", "/x", 200).Queries); got != 0 {
		t.Errorf("uninstrumented Open recorded %d queries, want 0", got)
	}
}

// --- driver.ErrSkip coverage (F6) ------------------------------------------
//
// modernc.org/sqlite's conn and stmt always implement the optional
// Execer/QueryerContext and StmtExecContext/StmtQueryContext interfaces and
// never decline a call, so every ErrSkip branch in debugConn/wrapRows
// (instrument.go) is unreachable by every test above. Two fake driver.Conn
// implementations force each branch: fakeBareConn simply omits
// ExecerContext/QueryerContext altogether (the "driver never had the fast
// path" case); fakeSkipConn implements them but declines every call via
// driver.ErrSkip (the "driver has the fast path but is skipping this
// particular call" case — the one production code actually forwards via
// errors.Is(err, driver.ErrSkip)). Both cases fall back through Prepare to a
// stmt implementing only the legacy Value-based Exec/Query — no
// StmtExecContext/StmtQueryContext — so the same test also exercises
// debugStmt's ctx-less fallback path.

type fakeResult struct{}

func (fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (fakeResult) RowsAffected() (int64, error) { return 1, nil }

type fakeRows struct{ done bool }

func (r *fakeRows) Columns() []string { return []string{"x"} }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = int64(1)
	return nil
}

// fakeStmt implements only the legacy driver.Stmt methods, so debugStmt must
// fall back to them (no StmtExecContext/StmtQueryContext here).
type fakeStmt struct{}

func (fakeStmt) Close() error  { return nil }
func (fakeStmt) NumInput() int { return -1 }

func (fakeStmt) Exec(args []driver.Value) (driver.Result, error) { //nolint:staticcheck
	return fakeResult{}, nil
}

func (fakeStmt) Query(args []driver.Value) (driver.Rows, error) { //nolint:staticcheck
	return &fakeRows{}, nil
}

// fakeBareConn implements neither ExecerContext nor QueryerContext, forcing
// debugConn.ExecContext/QueryContext to hit their "not ok" branches
// (instrument.go's ExecContext/QueryContext, the `if !ok { return nil,
// driver.ErrSkip }` lines).
type fakeBareConn struct{}

func (fakeBareConn) Prepare(string) (driver.Stmt, error) { return fakeStmt{}, nil }
func (fakeBareConn) Close() error                        { return nil }
func (fakeBareConn) Begin() (driver.Tx, error)           { return nil, errors.New("no tx") } //nolint:staticcheck

// fakeSkipConn implements Execer/QueryerContext but declines every call —
// the case modernc never exercises but the driver.Conn contract allows for.
type fakeSkipConn struct{ fakeBareConn }

func (fakeSkipConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return nil, driver.ErrSkip
}

func (fakeSkipConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, driver.ErrSkip
}

type fakeBareDriver struct{}

func (fakeBareDriver) Open(string) (driver.Conn, error) { return fakeBareConn{}, nil }

type fakeSkipDriver struct{}

func (fakeSkipDriver) Open(string) (driver.Conn, error) { return fakeSkipConn{}, nil }

func init() {
	sql.Register("debugbar-fake-bare", &debugDriver{inner: fakeBareDriver{}})
	sql.Register("debugbar-fake-skip", &debugDriver{inner: fakeSkipDriver{}})
}

// TestInstrumentErrSkipDoesNotDoubleCountOrLeak drives both fake drivers
// above through the real debugDriver/debugConn/debugStmt wrapper (not a
// reimplementation of it) and checks the two things a regression here would
// break silently: a phantom "driver: skip fast-path" row never appears (the
// error text is never a real query's Err), and the statement that
// database/sql retries through Prepare after the skip is recorded exactly
// once, not twice.
func TestInstrumentErrSkipDoesNotDoubleCountOrLeak(t *testing.T) {
	for _, tc := range []struct {
		name       string
		driverName string
	}{
		{"conn lacks ExecerContext/QueryerContext", "debugbar-fake-bare"},
		{"conn declines via ErrSkip", "debugbar-fake-skip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := sql.Open(tc.driverName, "test")
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer db.Close()

			ctx, rec := recCtx()

			if _, err := db.ExecContext(ctx, "INSERT INTO t VALUES (1)"); err != nil {
				t.Fatalf("ExecContext: %v (ErrSkip must not leak to the caller)", err)
			}
			rows, err := db.QueryContext(ctx, "SELECT 1")
			if err != nil {
				t.Fatalf("QueryContext: %v (ErrSkip must not leak to the caller)", err)
			}
			for rows.Next() {
			}
			if err := rows.Close(); err != nil {
				t.Fatalf("rows.Close: %v", err)
			}

			c := rec.Finish("GET", "/x", 200)
			if len(c.Queries) != 2 {
				t.Fatalf("got %d recorded statements, want exactly 2 (one Exec, one Query) — a phantom ErrSkip row or a double-count would change this: %+v", len(c.Queries), c.Queries)
			}
			for _, q := range c.Queries {
				if q.Err != "" {
					t.Errorf("query %q recorded Err = %q, want no phantom ErrSkip error", q.SQL, q.Err)
				}
			}
		})
	}
}

func TestRegisterDebugDriverIsIdempotentPerName(t *testing.T) {
	probe, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	inner := probe.Driver()
	probe.Close()

	name := "sqlite-debugbar-test-" + strings.ReplaceAll(t.Name(), "/", "_")
	if err := RegisterDebugDriver(name, inner); err != nil {
		t.Fatalf("first registration: %v", err)
	}
	// sql.Register panics on a duplicate name; a second Open in the same
	// process (every test, every restart path) must not.
	if err := RegisterDebugDriver(name, inner); err != nil {
		t.Fatalf("second registration: %v", err)
	}
	db, err := sql.Open(name, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, rec := recCtx()
	if _, err := db.ExecContext(ctx, `CREATE TABLE t (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if got := rec.Finish("GET", "/", 200).Queries; len(got) != 1 {
		t.Fatalf("statement through a RegisterDebugDriver driver not captured: %+v", got)
	}
}
