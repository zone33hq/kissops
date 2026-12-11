// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"time"

	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Two pools, two roles.
//
//   - app runs every user-facing query as kissops_app: NOBYPASSRLS, not the
//     owner of any table, so row-level security actually applies to it.
//   - admin runs migrations, pre-auth credential lookups and instance-wide
//     maintenance as kissops_admin, which has BYPASSRLS.
//
// They are separate pools rather than one pool with SET ROLE so that a bug on
// the tenant path cannot acquire the privileged role, and so the small admin
// pool cannot starve tenant traffic.
type DB struct {
	app   *sqlstore.DB
	admin *sqlstore.DB
}

// Sizing. 25 is the usual "about 2x vCPU" starting point for a single app
// process, and one process at 500 tenants does not need a pooler in front. The
// admin pool is deliberately tiny: it is for migrations and a handful of
// credential lookups, and a small ceiling makes a runaway there obvious.
const (
	// appPoolName and adminPoolName land in application_name, so
	// pg_stat_activity says which pool a connection belongs to — and so the
	// driver can tell whether an unscoped statement is a bug (see
	// isTenantPool).
	appPoolName   = "kissops-app"
	adminPoolName = "kissops-admin"

	appMaxConns   = 25
	adminMaxConns = 4
	connLifetime  = 30 * time.Minute
	connIdleTime  = 5 * time.Minute
)

// Open connects both pools and applies the migrations, unless noMigrate is
// set.
//
// appURL and adminURL are the same database reached as different roles. When
// adminURL is empty the app URL is used for both — a single-tenant on-prem
// install where RLS buys nothing is allowed to run without the split, and
// EnableRLS is what turns the distinction on.
//
// noMigrate is for read-only diagnostics (a support bundle): it skips the
// admin pool's ApplyMigrations, the same way the app pool already never
// migrates (see AttachNoMigrate below). It assumes the database has already
// been migrated by a normal boot — MigrationState still works, since it only
// reads the embedded FS and schema_migrations.
//
// instrument routes both pools through the debug bar's recording driver; see
// spec 2026-10-06.
func Open(ctx context.Context, appURL, adminURL string, noMigrate, instrument bool) (*DB, error) {
	registerRLSDriver()
	driverName := rlsDriverName
	if instrument {
		if err := registerRLSDebugDriver(); err == nil {
			driverName = rlsDebugDriverName
		} else {
			slog.Warn("debug bar: Postgres recording driver unavailable, capturing nothing", "err", err)
		}
		// On registration failure fall through to the plain driver: a debug
		// feature must never stop the server from starting (same rule as
		// sqlstore.Open).
	}
	splitRoles := adminURL != ""
	if !splitRoles {
		adminURL = appURL
	}

	admin, err := openPool(adminURL, adminPoolName, adminMaxConns, driverName)
	if err != nil {
		return nil, fmt.Errorf("open admin pool: %w", err)
	}
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}

	// Migrations run as the privileged role: they create tables, and the app
	// role must not own tables or FORCE ROW LEVEL SECURITY would not apply
	// to it.
	var adminDB *sqlstore.DB
	if noMigrate {
		adminDB = sqlstore.AttachNoMigrate(admin, Dialect{}, migrationsSub())
	} else {
		adminDB, err = sqlstore.Attach(ctx, admin, Dialect{}, migrationsSub())
		if err != nil {
			admin.Close()
			return nil, err
		}
	}

	// The migrations just created kissops_app as NOLOGIN with no password;
	// give it the credentials the operator configured, so first boot works
	// without a manual step. Only when the two-role split was actually asked
	// for — a single URL means a single-tenant install with no split. Skipped
	// under noMigrate: a diagnostic run targets a database a normal boot has
	// already configured, and resetting the role's credentials is a write
	// this path has no reason to make.
	if splitRoles && !noMigrate {
		if err := ensureAppRoleLogin(ctx, admin, appURL); err != nil {
			admin.Close()
			return nil, err
		}
	}

	app, err := openPool(appURL, appPoolName, appMaxConns, driverName)
	if err != nil {
		admin.Close()
		return nil, fmt.Errorf("open app pool: %w", err)
	}
	if err := app.PingContext(ctx); err != nil {
		app.Close()
		admin.Close()
		return nil, fmt.Errorf("ping app pool: %w", err)
	}
	appDB := sqlstore.AttachNoMigrate(app, Dialect{}, migrationsSub())

	return &DB{app: appDB, admin: adminDB}, nil
}

func openPool(rawURL, appName string, maxConns int, driverName string) (*sql.DB, error) {
	dsn, err := withApplicationName(rawURL, appName)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(maxConns)
	// Idle equal to open: Postgres connections are expensive to establish, and
	// churning them under a steady ingest load is pure overhead.
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxLifetime(connLifetime)
	db.SetConnMaxIdleTime(connIdleTime)
	return db, nil
}

// withApplicationName stamps application_name so pg_stat_activity says which
// pool a connection belongs to. Diagnosing "which of these is the tenant path"
// at 2am is worth the four lines.
func withApplicationName(rawURL, name string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse database url: %w", err)
	}
	q := u.Query()
	if q.Get("application_name") == "" {
		q.Set("application_name", name)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func migrationsSub() fs.FS { return migrationsFS }

// App is the tenant-scoped handle every store is built on.
func (d *DB) App() *sqlstore.DB { return d.app }

// Admin is the privileged handle, for pre-auth lookups and maintenance.
func (d *DB) Admin() *sqlstore.DB { return d.admin }

func (d *DB) Close() error {
	appErr := d.app.Close()
	adminErr := d.admin.Close()
	if appErr != nil {
		return appErr
	}
	return adminErr
}
