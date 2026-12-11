// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/url"
	"os"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// The tenant scope is set by wrapping the driver rather than by threading a
// transaction through every store method.
//
// Every statement arrives with a context, and a driver.Conn is pinned to one
// backend for the duration of a call, so the wrapper can set app.org_id on the
// same connection immediately before the statement runs. That is the whole
// mechanism: ~200 lines here instead of restructuring 103 method bodies, and
// the SQLite path pays nothing because it never sees this driver.
//
// Two properties make it safe rather than merely convenient:
//
//   - It is set before EVERY statement and EVERY transaction, not once per
//     request, so a pooled connection can never carry a previous tenant's
//     value into the next caller's query.
//   - No org on the context means app.org_id is set to the empty string, and
//     every policy compares org_id against ” — which matches nothing. The
//     failure mode is zero rows, never another tenant's rows.
//
// `SET LOCAL app.org_id = $1` is not an option: SET takes no bind parameter, so
// the tenant id would have to be interpolated into SQL. set_config() is the
// parameterised form.
const setScopeSQL = `SELECT set_config('app.org_id', $1, false)`

const rlsDriverName = "pgx-kissops-rls"

var registerOnce sync.Once

func registerRLSDriver() {
	registerOnce.Do(func() {
		sql.Register(rlsDriverName, &rlsDriver{inner: stdlib.GetDefaultDriver()})
	})
}

// rlsDebugDriverName is the RLS driver wrapped by the debug bar's recording
// driver (spec 2026-10-06 D1): database/sql → recorder → RLS → pgx. Registered
// only when the debug bar is on, so with it off the recorder is not on the
// query path at all.
const rlsDebugDriverName = "pgx-kissops-rls-debugbar"

func registerRLSDebugDriver() error {
	registerRLSDriver()
	return sqlstore.RegisterDebugDriver(rlsDebugDriverName, &rlsDriver{inner: stdlib.GetDefaultDriver()})
}

// StrictScope turns the quiet half of fail-closed into a loud one: a tenant-path
// statement that arrives with no org and no AsSystem marker is refused outright
// instead of being scoped to ” and matching nothing.
//
// Off by default, and it must stay that way in production. There, a forgotten
// scope returning zero rows is the desired behaviour — one bad code path
// renders an empty page, it does not take the instance down. Set
// KISSOPS_RLS_STRICT=1 in test and CI, where the opposite is true: a silent
// empty result is indistinguishable from "there is no data", which is exactly
// how the public status page shipped broken on this backend.
//
// An atomic rather than a plain bool because tests toggle it while a pool is
// live, and every statement reads it.
var StrictScope atomic.Bool

func init() { StrictScope.Store(os.Getenv("KISSOPS_RLS_STRICT") == "1") }

type rlsDriver struct{ inner driver.Driver }

func (d *rlsDriver) Open(name string) (driver.Conn, error) {
	c, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return &rlsConn{inner: c, tenantPool: isTenantPool(name)}, nil
}

// isTenantPool reports whether a DSN belongs to the tenant-facing pool.
//
// Strict mode has to distinguish the two pools, because only one of them is
// ever wrong to reach unscoped. The app pool carries user traffic and must
// always know its tenant. The admin pool exists precisely for the statements
// that cannot — resolving a session cookie is what tells you the org, so it
// runs before any org is known — and firing on those would break login, ingest
// and every public page the moment the flag went on.
//
// openPool already stamps application_name for pg_stat_activity, so the
// discriminator is there for free. A DSN this cannot parse is treated as NOT
// the tenant pool: strict mode is a development aid, and a false alarm that
// breaks the suite costs more than a missed one.
func isTenantPool(dsn string) bool {
	u, err := url.Parse(dsn)
	if err != nil {
		return false
	}
	return u.Query().Get("application_name") == appPoolName
}

// OpenConnector is what database/sql actually uses when the driver implements
// it — pgx does — so it has to be forwarded or the wrapper is bypassed.
func (d *rlsDriver) OpenConnector(name string) (driver.Connector, error) {
	dc, ok := d.inner.(driver.DriverContext)
	if !ok {
		return nil, fmt.Errorf("postgres: inner driver has no OpenConnector")
	}
	c, err := dc.OpenConnector(name)
	if err != nil {
		return nil, err
	}
	return &rlsConnector{inner: c, drv: d, tenantPool: isTenantPool(name)}, nil
}

type rlsConnector struct {
	inner      driver.Connector
	drv        driver.Driver
	tenantPool bool
}

func (c *rlsConnector) Connect(ctx context.Context) (driver.Conn, error) {
	inner, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &rlsConn{inner: inner, tenantPool: c.tenantPool}, nil
}

func (c *rlsConnector) Driver() driver.Driver { return c.drv }

// rlsConn sets the tenant scope ahead of each statement.
//
// lastOrg is a per-connection memo. Requests for one tenant tend to arrive in
// runs on a warm pool, so it removes most of the extra round trip; correctness
// does not depend on it, because a miss simply sets the value again.
type rlsConn struct {
	inner   driver.Conn
	lastOrg string
	scoped  bool
	// tenantPool marks the user-facing pool, the only one on which an unscoped
	// statement is a bug. See isTenantPool.
	tenantPool bool
}

func (c *rlsConn) scope(ctx context.Context) error {
	org := ""
	system := tenant.IsSystem(ctx)
	if !system {
		if o, ok := tenant.From(ctx); ok {
			org = string(o)
		}
	}
	// Refuse rather than scope to '' — see StrictScope. Only on the tenant
	// pool, and only when nobody said this was deliberate.
	if org == "" && !system && c.tenantPool && StrictScope.Load() {
		return fmt.Errorf("postgres: statement on the tenant pool has no tenant scope; " +
			"bind one with tenant.With, or mark it tenant.AsSystem if it is deliberately instance-wide")
	}
	if c.scoped && c.lastOrg == org {
		return nil
	}
	ex, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return fmt.Errorf("postgres: driver conn has no ExecerContext")
	}
	if _, err := ex.ExecContext(ctx, setScopeSQL,
		[]driver.NamedValue{{Ordinal: 1, Value: org}}); err != nil {
		// A failed scope must not fall through to an unscoped query.
		c.scoped = false
		return fmt.Errorf("set tenant scope: %w", err)
	}
	c.lastOrg, c.scoped = org, true
	return nil
}

func (c *rlsConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.scope(ctx); err != nil {
		return nil, err
	}
	return c.inner.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c *rlsConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.scope(ctx); err != nil {
		return nil, err
	}
	return c.inner.(driver.ExecerContext).ExecContext(ctx, q, args)
}

// BeginTx is scoped too, and it is the load-bearing one: the batch-insert paths
// prepare a statement inside a transaction, and a driver.Stmt executed later
// never passes back through QueryContext. Scoping at BEGIN covers every
// statement in the transaction with a single set_config.
func (c *rlsConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := c.scope(ctx); err != nil {
		return nil, err
	}
	return c.inner.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c *rlsConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	if err := c.scope(ctx); err != nil {
		return nil, err
	}
	return c.inner.(driver.ConnPrepareContext).PrepareContext(ctx, q)
}

func (c *rlsConn) Prepare(q string) (driver.Stmt, error) { return c.inner.Prepare(q) }
func (c *rlsConn) Close() error                          { return c.inner.Close() }

// Begin is the pre-context legacy path. database/sql only reaches it when
// ConnBeginTx is absent, which it is not — but an unscoped transaction is
// exactly the hole this package exists to close, so refuse rather than allow.
func (c *rlsConn) Begin() (driver.Tx, error) {
	return nil, fmt.Errorf("postgres: Begin without a context is not supported; the tenant scope needs one")
}

// ResetSession runs when a connection returns to the pool. Forgetting the memo
// there means a connection handed to a different tenant always re-scopes.
func (c *rlsConn) ResetSession(ctx context.Context) error {
	c.lastOrg, c.scoped = "", false
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *rlsConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

var (
	_ driver.DriverContext      = (*rlsDriver)(nil)
	_ driver.QueryerContext     = (*rlsConn)(nil)
	_ driver.ExecerContext      = (*rlsConn)(nil)
	_ driver.ConnBeginTx        = (*rlsConn)(nil)
	_ driver.ConnPrepareContext = (*rlsConn)(nil)
	_ driver.SessionResetter    = (*rlsConn)(nil)
	_ driver.Validator          = (*rlsConn)(nil)
)
