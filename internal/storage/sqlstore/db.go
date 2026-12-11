// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package sqlstore is the database/sql implementation of the storage ports.
//
// One set of query code, two dialects. Almost all of the SQL here is valid on
// both SQLite and Postgres — the schema was written for that on purpose (TEXT
// and INTEGER columns, ISO-8601 timestamps, `ON CONFLICT … DO UPDATE` and never
// `INSERT OR REPLACE`) — so the handful of statements that genuinely differ go
// through Dialect rather than being written twice.
//
// The SQLite engine lives here rather than in its own package because the
// package's tests are white-box: they reach unexported helpers, so code and
// tests have to share a package, and the tests need a real database to open.
// internal/storage/postgres supplies its own Dialect and migrations and reuses
// these types, overriding only the methods where Postgres earns something —
// partitioned retention, COPY ingest, DISTINCT ON.
package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// DB wraps a *sql.DB and exposes migration application + access to the wrapped
// connection. The Dialect is fixed at Open and reachable from every store.
type DB struct {
	db *sql.DB
	// admin is the privileged pool, when the engine has one. Postgres runs
	// pre-auth credential lookups and instance-wide maintenance there, because
	// row-level security cannot express "resolve a session token before any
	// org is known". SQLite leaves it nil and Sys() falls back to db, which is
	// correct: there is no second role to fall back from.
	admin *sql.DB
	d     Dialect
	// migrations is the engine's migration set. SQLite replays 0001-0034 as
	// history; Postgres ships one consolidated baseline instead, because it is
	// greenfield and replaying 33 ALTER TABLE steps to reach a schema we
	// already know is 33x the surface for a translation bug.
	migrations fs.FS
}

// Open opens a SQLite database at path (use ":memory:" for tests). Sets WAL
// mode for file-backed paths and applies all embedded migrations.
//
// With WithQueryRecorder(), statements are routed through the instrumented
// driver (instrument.go) so the debug bar can capture them. Without it, the
// plain driver is used and there is no wrapper in the query path at all.
func Open(ctx context.Context, path string, opts ...Option) (*DB, error) {
	var o openOpts
	for _, fn := range opts {
		fn(&o)
	}
	driverName := "sqlite"
	if o.instrument {
		if err := registerSQLiteDebugDriver(); err == nil {
			driverName = debugDriverName
		}
		// On registration failure we fall through to the plain driver: a
		// debug feature must never stop the server from starting.
	}

	// cache_size is negative to mean KiB rather than pages: -65536 is 64 MB,
	// against SQLite's 2 MB default, which is what every install ran on until
	// now regardless of database size. The budget is per connection and this
	// pool is capped at one (below), so 64 MB is also the total — deliberately
	// modest because this number ships in a self-hosted binary and has to be
	// harmless on a 1 GB VM. The read-only pool in dbstat.go does NOT set it.
	//
	// synchronous=NORMAL is the standard pairing with WAL: a power loss can
	// cost the last transactions, but never corrupts the file. Losing the last
	// few telemetry events to a power cut is an acceptable trade for not
	// fsyncing on every commit of an ingest-heavy workload.
	if err := ensureParentDir(path); err != nil {
		return nil, err
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)" +
		"&_pragma=cache_size(-65536)&_pragma=synchronous(1)"
	conn, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("sql.Open: %w", err)
	}
	if err := conn.PingContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	conn.SetMaxOpenConns(1)

	// INCREMENTAL lets freed pages be handed back to the OS by an explicit
	// incremental_vacuum, instead of the file only ever growing. This must run
	// before any table exists, hence before ApplyMigrations — on a database
	// that already has content the pragma is a no-op and a one-off
	// `PRAGMA auto_vacuum=INCREMENTAL; VACUUM;` is required instead (see the
	// storage-bounds runbook).
	if _, err := conn.ExecContext(ctx, "PRAGMA auto_vacuum=INCREMENTAL"); err != nil {
		conn.Close()
		return nil, fmt.Errorf("set auto_vacuum: %w", err)
	}

	if path != ":memory:" {
		if _, err := conn.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
			conn.Close()
			return nil, fmt.Errorf("set WAL: %w", err)
		}
	}

	d := &DB{db: conn, d: SQLiteDialect{}, migrations: migrationsFS}
	if !o.noMigrations {
		if err := d.ApplyMigrations(ctx); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return d, nil
}

func (d *DB) Close() error { return d.db.Close() }

// SQL returns the underlying *sql.DB for store implementations.
func (d *DB) SQL() *Conn { return &Conn{db: d.db, d: d.d} }

// Dialect is the engine this database is speaking.
func (d *DB) Dialect() Dialect { return d.d }

// Raw is the unwrapped pool, for migration bookkeeping and dialect maintenance
// statements that are already written in the engine's own spelling.
func (d *DB) Raw() *sql.DB { return d.db }

// Sys is the handle for statements that are deliberately not tenant-scoped.
//
// Two kinds, and only two. Pre-auth lookups resolve a credential to an org and
// therefore cannot know it yet — session cookies, ingest tokens, routing keys,
// ping tokens, API keys, magic links, invitation tokens, public status-page
// slugs. Instance-wide maintenance has no tenant at all — enumerating orgs for
// the worker fan-out, the diagnostics tables.
//
// Every call site carries a comment saying which it is. Anything else reaching
// for this is a bug: on Postgres it runs with BYPASSRLS.
func (d *DB) Sys() *Conn {
	if d.admin != nil {
		return &Conn{db: d.admin, d: d.d}
	}
	return &Conn{db: d.db, d: d.d}
}

// WithAdmin returns a copy of d that routes Sys() to the given privileged pool.
func (d *DB) WithAdmin(admin *sql.DB) *DB {
	c := *d
	c.admin = admin
	return &c
}

// ApplyMigrations runs every migration this binary carries that is not
// already recorded in schema_migrations.
//
// Note the split handle: it reads the applied set through appliedVersions,
// which goes via d.Sys(), and it writes the schema_migrations row and runs
// the migration body through d.db directly. That is inert today — both
// callers (sqlstore.Open for SQLite, sqlstore.Attach from postgres.Open) run
// on a DB whose admin is still nil, so Sys() falls back to db — but it is a
// trap on any handle where WithAdmin has been used. There the read would see
// the privileged role's view of schema_migrations while the write went
// through the tenant pool, which on Postgres has REVOKE ALL on that table
// (0036_rls.sql). The INSERT shares the migration's transaction, so the whole
// thing rolls back and the runner fails on every pending migration with
// "record NNNN_x.sql: permission denied" — a read that worked and a write
// that could not, for no reason visible in the error. If a caller ever needs
// to migrate through an admin-bearing handle, route this transaction through
// Sys() too, in the same commit.
func (d *DB) ApplyMigrations(ctx context.Context) error {
	unlock, err := d.lockMigrations(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	if err := d.ensureSchemaMigrationsTable(ctx); err != nil {
		return err
	}

	applied, err := d.appliedVersions(ctx)
	if err != nil {
		return err
	}

	files, err := fs.ReadDir(d.migrations, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	type entry struct {
		version int
		name    string
	}
	var entries []entry
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".sql") {
			continue
		}
		v, err := parseVersion(f.Name())
		if err != nil {
			return err
		}
		entries = append(entries, entry{v, f.Name()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].version < entries[j].version })

	for _, e := range entries {
		// Membership, not a high-water mark: comparing against MAX(version)
		// meant a migration that had never run was skipped *permanently* as
		// soon as any higher version was applied — exactly what happens when
		// two branches merge migrations out of order.
		if applied[e.version] {
			continue
		}
		body, err := fs.ReadFile(d.migrations, "migrations/"+e.name)
		if err != nil {
			return fmt.Errorf("read %s: %w", e.name, err)
		}
		tx, err := d.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("exec %s: %w", e.name, err)
		}
		if _, err := tx.ExecContext(ctx,
			d.d.Rebind("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)"),
			e.version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record %s: %w", e.name, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// lockMigrations serialises ApplyMigrations across processes on Postgres:
// replicas booting together would otherwise run the same DDL at once, and all
// but one fail mid-boot (a duplicate pg_type row for CREATE TABLE IF NOT
// EXISTS, or a duplicate schema_migrations version). It takes a session-level
// advisory lock on a connection of its own; the migrations themselves run on
// other connections of the pool. The second replica blocks until the first
// commits, then finds every version applied. One key for the whole database,
// not one per schema: 0036_rls.sql creates and grants cluster-wide roles, and
// two schemas migrating at once (the test suites) fail on those with "tuple
// concurrently updated".
// SQLite needs nothing: its single connection already serialises, and two
// processes on one file are refused by the file lock.
func (d *DB) lockMigrations(ctx context.Context) (unlock func(), err error) {
	if d.d.Name() != "postgres" {
		return func() {}, nil
	}
	conn, err := d.db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("migration lock: %w", err)
	}
	const key = `hashtext('kissops.migrations')`
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(`+key+`)`); err != nil {
		conn.Close()
		return nil, fmt.Errorf("migration lock: %w", err)
	}
	return func() {
		// A fresh context: the caller's may be cancelled, and the lock must
		// still be released before the connection goes back to the pool.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(ctx, `SELECT pg_advisory_unlock(`+key+`)`)
		conn.Close()
	}, nil
}

// MigrationState reports which migrations this binary carries and which the
// database has recorded.
//
// The runner is membership-based, so a migration numbered below the current
// maximum can still be missing — that was a real production bug, and Missing
// is how a support bundle surfaces it without anyone reading a table by hand.
type MigrationState struct {
	Embedded []int `json:"embedded"`
	Applied  []int `json:"applied"`
	Missing  []int `json:"missing"`
}

// MigrationState compares the migrations embedded in this binary against the
// versions schema_migrations has recorded, and reports both sets plus the
// files embedded but never recorded.
func (d *DB) MigrationState(ctx context.Context) (MigrationState, error) {
	applied, err := d.appliedVersions(ctx)
	if err != nil {
		return MigrationState{}, err
	}
	files, err := fs.ReadDir(d.migrations, "migrations")
	if err != nil {
		return MigrationState{}, fmt.Errorf("read migrations dir: %w", err)
	}

	var st MigrationState
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".sql") {
			continue
		}
		v, err := parseVersion(f.Name())
		if err != nil {
			return MigrationState{}, err
		}
		st.Embedded = append(st.Embedded, v)
		if !applied[v] {
			st.Missing = append(st.Missing, v)
		}
	}
	for v := range applied {
		st.Applied = append(st.Applied, v)
	}
	sort.Ints(st.Embedded)
	sort.Ints(st.Applied)
	sort.Ints(st.Missing)
	return st, nil
}

func (d *DB) ensureSchemaMigrationsTable(ctx context.Context) error {
	// INTEGER/TEXT are spelled the same in both engines, and applied_at is
	// bookkeeping nobody sorts on, so it stays TEXT rather than earning a
	// per-dialect type.
	_, err := d.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`)
	return err
}

// appliedVersions returns the set of migration versions already recorded.
// Deliberately a set rather than MAX(version): the runner must apply any file
// it has never run, even one numbered below something already applied.
func (d *DB) appliedVersions(ctx context.Context) (map[int]bool, error) {
	// Unscoped by design — instance-wide work that has no tenant: migration
	// bookkeeping applies to the whole install, not one org. On Postgres the
	// tenant role has REVOKE ALL on schema_migrations (0036_rls.sql), so a
	// tenant-path read fails outright — which is what the support bundle's
	// migrations collector was hitting (MigrationState calls this on
	// Stores.DB, whose db field is the tenant pool). At boot, both callers
	// (sqlstore.Open for SQLite, sqlstore.Attach from postgres.Open) run on a
	// DB whose admin is still nil, so Sys() falls back to db there — a no-op
	// on the boot path.
	rows, err := d.Sys().QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("read applied versions: %w", err)
	}
	defer rows.Close()

	applied := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("scan applied version: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read applied versions: %w", err)
	}
	return applied, nil
}

func parseVersion(name string) (int, error) {
	cut := strings.SplitN(name, "_", 2)
	if len(cut) < 2 {
		return 0, fmt.Errorf("migration filename missing prefix: %s", name)
	}
	return strconv.Atoi(cut[0])
}

// AttachNoMigrate builds a DB around an already-open pool without running
// migrations. Used for a second pool onto a database another handle has
// already migrated — the Postgres app pool, which must not own tables.
//
// migrations is still recorded even though this handle never applies them:
// MigrationState only reads the embedded FS, it never touches a table, so
// there is no reason this handle can't answer it too — and it has to, since
// Stores.DB (the tenant pool a support bundle's migrations.json collector
// calls MigrationState on) is built exactly this way. Leaving it nil here is
// what made fs.ReadDir(nil, "migrations") panic once appliedVersions's Sys()
// fix let MigrationState get past the permission-denied error that used to
// mask it.
func AttachNoMigrate(pool *sql.DB, d Dialect, migrations fs.FS) *DB {
	return &DB{db: pool, d: d, migrations: migrations}
}

// Attach builds a DB around an already-open pool for an engine other than
// SQLite, then runs that engine's migrations. The pool is the caller's to
// configure — connection limits and lifetimes are engine business — and
// becomes this DB's to close.
func Attach(ctx context.Context, pool *sql.DB, d Dialect, migrations fs.FS) (*DB, error) {
	db := &DB{db: pool, d: d, migrations: migrations}
	if err := db.ApplyMigrations(ctx); err != nil {
		return nil, err
	}
	return db, nil
}

// ensureParentDir creates the directory a database file lives in, so the
// default ./data/kissops.db works on a clean checkout instead of failing with
// SQLite's bare "unable to open database file". In-memory databases and
// file: URIs are left alone. 0o750: the database holds every secret the
// instance has, so other local users get nothing.
func ensureParentDir(path string) error {
	if path == "" || strings.HasPrefix(path, ":memory:") || strings.HasPrefix(path, "file:") {
		return nil
	}
	dir := filepath.Dir(path)
	if dir == "." {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create database directory %s: %w", dir, err)
	}
	return nil
}
