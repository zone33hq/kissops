// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/debugbar"
)

// The five optional interfaces modernc's *rows implements (sqlite.go:40-44).
// database/sql type-asserts for each; a wrapper that omits one degrades
// (*sql.Rows).ColumnTypes() silently — no compile error, no runtime error,
// just wrong metadata. Pinning them here turns that into a compile error.
var (
	_ driver.RowsColumnTypeDatabaseTypeName = (*debugRows)(nil)
	_ driver.RowsColumnTypeLength           = (*debugRows)(nil)
	_ driver.RowsColumnTypeNullable         = (*debugRows)(nil)
	_ driver.RowsColumnTypePrecisionScale   = (*debugRows)(nil)
	_ driver.RowsColumnTypeScanType         = (*debugRows)(nil)
)

// debugDriverName is the second driver registration. Registering under a new
// name (rather than replacing "sqlite") is what makes the feature free when
// disabled: without the option, Open uses the plain driver and no wrapper ever
// enters the query path.
const debugDriverName = "sqlite-debugbar"

var (
	debugDriversMu sync.Mutex
	debugDrivers   = map[string]bool{}
)

// RegisterDebugDriver registers the recording driver around inner under name.
// It is engine-neutral: the SQLite path registers it around modernc's driver,
// the Postgres path around the RLS driver. Registration is once per name —
// sql.Register panics on a duplicate, and Open runs more than once per
// process (every test, a support bundle next to a live server).
func RegisterDebugDriver(name string, inner driver.Driver) error {
	debugDriversMu.Lock()
	defer debugDriversMu.Unlock()
	if debugDrivers[name] {
		return nil
	}
	if inner == nil {
		return errors.New("debugbar: nil inner driver")
	}
	sql.Register(name, &debugDriver{inner: inner})
	debugDrivers[name] = true
	return nil
}

// registerSQLiteDebugDriver registers debugDriverName around modernc's driver.
//
// modernc's *Driver is a plain driver.Driver (no DriverContext, no
// OpenConnector), and the constructor is unexported, so the only way to reach
// the registered instance is to open a throwaway handle and ask for it. That
// also preserves any connection hooks registered on it.
func registerSQLiteDebugDriver() error {
	debugDriversMu.Lock()
	done := debugDrivers[debugDriverName]
	debugDriversMu.Unlock()
	if done {
		return nil
	}
	probe, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	inner := probe.Driver()
	probe.Close()
	return RegisterDebugDriver(debugDriverName, inner)
}

// --- options -------------------------------------------------------------

type openOpts struct {
	instrument   bool
	noMigrations bool
}

// Option configures Open.
type Option func(*openOpts)

// WithQueryRecorder routes this database through the instrumented driver, so
// statements carrying a debugbar.Recorder on their context are captured.
func WithQueryRecorder() Option { return func(o *openOpts) { o.instrument = true } }

// WithoutMigrations skips ApplyMigrations at Open. It exists for read-only
// diagnostics — a support bundle is generated on a box that may already be
// struggling, and applying pending migrations is a write with real
// consequences (an already-broken system is exactly the wrong place for a
// diagnostic command to change schema). MigrationState still works: it only
// reads the embedded FS and schema_migrations, neither of which requires the
// runner to have run first.
func WithoutMigrations() Option { return func(o *openOpts) { o.noMigrations = true } }

// DebugConnForTest wraps c the way the recording driver does. It exists so
// another package's test can assert which optional interfaces the wrapper
// exposes; nothing on a query path calls it.
func DebugConnForTest(c driver.Conn) driver.Conn { return &debugConn{inner: c} }

// --- driver --------------------------------------------------------------

type debugDriver struct{ inner driver.Driver }

func (d *debugDriver) Open(name string) (driver.Conn, error) {
	c, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return &debugConn{inner: c}, nil
}

type debugConn struct{ inner driver.Conn }

func (c *debugConn) Prepare(q string) (driver.Stmt, error) {
	s, err := c.inner.Prepare(q)
	if err != nil {
		return nil, err
	}
	return &debugStmt{inner: s, query: q}, nil
}

func (c *debugConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	p, ok := c.inner.(driver.ConnPrepareContext)
	if !ok {
		return c.Prepare(q)
	}
	s, err := p.PrepareContext(ctx, q)
	if err != nil {
		return nil, err
	}
	return &debugStmt{inner: s, query: q}, nil
}

func (c *debugConn) Close() error              { return c.inner.Close() }
func (c *debugConn) Begin() (driver.Tx, error) { return c.inner.Begin() } //nolint:staticcheck // required by driver.Conn

// Unwrap returns the inner driver.Conn this wrapper records around, for a
// caller that needs to reach the real engine driver directly —
// postgres.Explainer, which has to bypass database/sql's placeholder binding
// entirely to run Postgres's EXPLAIN (GENERIC_PLAN) with no bound values.
// Nothing on the ordinary query path calls this.
func (c *debugConn) Unwrap() driver.Conn { return c.inner }

func (c *debugConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.inner.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.inner.Begin() //nolint:staticcheck // fallback for drivers without ConnBeginTx
}

func (c *debugConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *debugConn) ResetSession(ctx context.Context) error {
	if s, ok := c.inner.(driver.SessionResetter); ok {
		return s.ResetSession(ctx)
	}
	return nil
}

func (c *debugConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// ExecContext and QueryContext handle the paths database/sql takes when it
// skips Prepare. When the inner conn doesn't implement the optional
// ExecerContext/QueryerContext interface at all, returning driver.ErrSkip is
// the documented signal to retry through Prepare instead — that retry lands
// in debugStmt, where the statement gets recorded once. When the inner conn
// does implement the interface but the call itself returns ErrSkip (also
// documented behavior: the driver is declining the fast path for this
// particular call), we forward that untouched and skip record: recording
// here in addition to the retry would double-count the statement and leave
// a phantom error row behind ("driver: skip fast-path..." is not a real
// query error).

func (c *debugConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	res, err := e.ExecContext(ctx, q, args)
	if errors.Is(err, driver.ErrSkip) {
		return res, err
	}
	record(ctx, q, time.Since(start), -1, err)
	return res, err
}

func (c *debugConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	qr, ok := c.inner.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	rows, err := qr.QueryContext(ctx, q, args)
	return wrapRows(ctx, q, start, rows, err)
}

// --- statement -----------------------------------------------------------

type debugStmt struct {
	inner driver.Stmt
	query string
}

func (s *debugStmt) Close() error  { return s.inner.Close() }
func (s *debugStmt) NumInput() int { return s.inner.NumInput() }

func (s *debugStmt) Exec(args []driver.Value) (driver.Result, error) { //nolint:staticcheck // required by driver.Stmt
	return s.inner.Exec(args) //nolint:staticcheck
}

func (s *debugStmt) Query(args []driver.Value) (driver.Rows, error) { //nolint:staticcheck // required by driver.Stmt
	return s.inner.Query(args) //nolint:staticcheck
}

// ExecContext and QueryContext must not return driver.ErrSkip when the inner
// stmt lacks the optional StmtExecContext/StmtQueryContext interface: unlike
// the conn-level Execer/Queryer interfaces, database/sql has no fallback for
// ErrSkip at the statement level (ctxDriverStmtExec/ctxDriverStmtQuery return
// it straight to the caller as a real error). Every driver.Stmt is required to
// implement the legacy Value-based Exec/Query, so we fall back to that
// ourselves instead, converting args the same way database/sql's own
// namedValueToValue does.

func (s *debugStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	start := time.Now()
	res, err := s.execContext(ctx, args)
	record(ctx, s.query, time.Since(start), -1, err)
	return res, err
}

func (s *debugStmt) execContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := s.inner.(driver.StmtExecContext); ok {
		return e.ExecContext(ctx, args)
	}
	dargs, err := namedValueToValue(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Exec(dargs) //nolint:staticcheck // fallback for a Stmt without StmtExecContext
}

func (s *debugStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	start := time.Now()
	rows, err := s.queryContext(ctx, args)
	return wrapRows(ctx, s.query, start, rows, err)
}

func (s *debugStmt) queryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if q, ok := s.inner.(driver.StmtQueryContext); ok {
		return q.QueryContext(ctx, args)
	}
	dargs, err := namedValueToValue(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Query(dargs) //nolint:staticcheck // fallback for a Stmt without StmtQueryContext
}

// namedValueToValue mirrors database/sql's unexported helper of the same
// name (ctxutil.go) — the conversion it applies before falling back to a
// Stmt's legacy Value-based Exec/Query.
func namedValueToValue(named []driver.NamedValue) ([]driver.Value, error) {
	dargs := make([]driver.Value, len(named))
	for i, p := range named {
		if len(p.Name) > 0 {
			return nil, errors.New("sql: driver does not support the use of Named Parameters")
		}
		dargs[i] = p.Value
	}
	return dargs, nil
}

// --- rows ----------------------------------------------------------------

// wrapRows records immediately on error, and otherwise defers recording until
// Close so that Dur covers row iteration too — on a streaming engine like
// SQLite most of a slow SELECT's cost is spent in Next, not in the initial
// call, and Rows cannot be known before iteration finishes.
//
// ErrSkip is deliberately not recorded: it is the conn-level QueryerContext
// declining the fast path (see debugConn.ExecContext), not a real query
// error, and database/sql is about to retry through Prepare/debugStmt, which
// will record the statement itself.
func wrapRows(ctx context.Context, query string, start time.Time, rows driver.Rows, err error) (driver.Rows, error) {
	if errors.Is(err, driver.ErrSkip) {
		return rows, err
	}
	if err != nil {
		record(ctx, query, time.Since(start), -1, err)
		return nil, err
	}
	rec := debugbar.RecorderFrom(ctx)
	if rec == nil {
		return rows, nil
	}
	return &debugRows{inner: rows, rec: rec, query: query, start: start, caller: callerFrame()}, nil
}

type debugRows struct {
	inner    driver.Rows
	rec      *debugbar.Recorder
	query    string
	caller   string
	start    time.Time
	n        int
	recorded bool
}

func (r *debugRows) Columns() []string { return r.inner.Columns() }

func (r *debugRows) Next(dest []driver.Value) error {
	err := r.inner.Next(dest)
	if err == nil {
		r.n++
	}
	return err
}

func (r *debugRows) Close() error {
	if !r.recorded {
		r.recorded = true
		r.rec.Add(debugbar.Query{
			SQL: r.query, Dur: time.Since(r.start), Rows: r.n, Caller: r.caller,
		})
	}
	return r.inner.Close()
}

// The five methods below are what the var block at the top of this file pins
// at compile time. Each forwards to the inner rows when it implements the
// interface, and falls back to a zero value otherwise — matching what
// database/sql itself does for a driver that never implemented the optional
// interface in the first place.

func (r *debugRows) ColumnTypeDatabaseTypeName(i int) string {
	if v, ok := r.inner.(driver.RowsColumnTypeDatabaseTypeName); ok {
		return v.ColumnTypeDatabaseTypeName(i)
	}
	return ""
}

func (r *debugRows) ColumnTypeLength(i int) (int64, bool) {
	if v, ok := r.inner.(driver.RowsColumnTypeLength); ok {
		return v.ColumnTypeLength(i)
	}
	return 0, false
}

func (r *debugRows) ColumnTypeNullable(i int) (bool, bool) {
	if v, ok := r.inner.(driver.RowsColumnTypeNullable); ok {
		return v.ColumnTypeNullable(i)
	}
	return false, false
}

func (r *debugRows) ColumnTypePrecisionScale(i int) (int64, int64, bool) {
	if v, ok := r.inner.(driver.RowsColumnTypePrecisionScale); ok {
		return v.ColumnTypePrecisionScale(i)
	}
	return 0, 0, false
}

func (r *debugRows) ColumnTypeScanType(i int) reflect.Type {
	if v, ok := r.inner.(driver.RowsColumnTypeScanType); ok {
		return v.ColumnTypeScanType(i)
	}
	return reflect.TypeOf(new(any)).Elem()
}

// --- recording -----------------------------------------------------------

func record(ctx context.Context, query string, dur time.Duration, rows int, err error) {
	rec := debugbar.RecorderFrom(ctx)
	if rec == nil {
		return
	}
	q := debugbar.Query{SQL: query, Dur: dur, Rows: rows, Caller: callerFrame()}
	if err != nil {
		q.Err = err.Error()
	}
	rec.Add(q)
}

// callerFrame walks up the stack to the first frame that is neither
// database/sql nor one of this package's own pass-through layers, yielding the
// store method that issued the query.
//
// The filter deliberately excludes only the plumbing files, not the whole
// package: store files ARE the intended answer, so a query from
// ListRouteTimings should report "meta_route_timings.go:82".
func callerFrame() string {
	var pcs [16]uintptr
	n := runtime.Callers(3, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if f.File != "" && !isInfraFrame(f.File) {
			return filepath.Base(f.File) + ":" + strconv.Itoa(f.Line)
		}
		if !more {
			return ""
		}
	}
}

func isInfraFrame(file string) bool {
	switch filepath.Base(file) {
	case "instrument.go":
		return true
	case "conn.go":
		// The Conn/Tx rebinding wrapper sits between every store method and
		// database/sql. Without this the debug bar would attribute every query
		// in the app to one line of conn.go.
		return true
	}
	return strings.Contains(filepath.ToSlash(file), "/database/sql/")
}
