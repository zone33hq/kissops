// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"io/fs"
	"strings"
	"testing"
)

func TestOpenAppliesMigrations(t *testing.T) {
	db, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	var version int
	row := db.SQL().QueryRowContext(context.Background(), "SELECT MAX(version) FROM schema_migrations")
	if err := row.Scan(&version); err != nil {
		t.Fatalf("scan schema_migrations: %v", err)
	}
	if version < 1 {
		t.Fatalf("want migration version >= 1, got %d", version)
	}
}

func TestOpenIsIdempotent(t *testing.T) {
	db, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	defer db.Close()

	if err := db.ApplyMigrations(context.Background()); err != nil {
		t.Fatalf("ApplyMigrations second time: %v", err)
	}
}

// TestOpen_SetsIncrementalAutoVacuum pins that fresh databases can reclaim
// space. auto_vacuum=0 is why the test VM's 4.1 GB file was 81% free pages:
// deletes return pages to the file's freelist, never to the disk, so the file
// only ever grows.
func TestOpen_SetsIncrementalAutoVacuum(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	var mode int
	if err := db.SQL().QueryRowContext(context.Background(),
		`PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if mode != 2 { // 2 = INCREMENTAL
		t.Fatalf("auto_vacuum = %d, want 2 (INCREMENTAL)", mode)
	}
}

// TestOpen_SetsCacheAndSynchronous pins the two DSN pragmas that every
// self-hosted install inherits. Until they were set, the server ran on
// SQLite's 2 MB default page cache against a multi-GB database, and fsynced on
// every commit of an ingest-heavy workload.
func TestOpen_SetsCacheAndSynchronous(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()

	var cacheSize int
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil {
		t.Fatalf("pragma cache_size: %v", err)
	}
	// Negative means KiB rather than pages; -65536 is 64 MB.
	if cacheSize != -65536 {
		t.Fatalf("cache_size = %d, want -65536 (64 MB)", cacheSize)
	}

	var sync int
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&sync); err != nil {
		t.Fatalf("pragma synchronous: %v", err)
	}
	if sync != 1 { // 1 = NORMAL
		t.Fatalf("synchronous = %d, want 1 (NORMAL)", sync)
	}
}

// TestOpenAppliesEveryMigrationFile asserts every embedded migration file ends
// up in schema_migrations, and that no two files claim the same version.
//
// Scope: on a fresh database every file applies in sorted order, so this alone
// cannot catch an out-of-order skip — TestApplyMigrations_AppliesOutOfOrderVersion
// covers that against a pre-migrated database. What this buys is the
// duplicate-version check, which catches the collision hazard that is live
// right now with three branches all claiming 0027.
func TestOpenAppliesEveryMigrationFile(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()

	files, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	want := map[int]string{}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".sql") {
			continue
		}
		v, err := parseVersion(f.Name())
		if err != nil {
			t.Fatalf("parseVersion(%s): %v", f.Name(), err)
		}
		if prev, dup := want[v]; dup {
			t.Fatalf("duplicate migration version %d: %s and %s", v, prev, f.Name())
		}
		want[v] = f.Name()
	}

	rows, err := db.SQL().QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	defer rows.Close()
	got := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got[v] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	for v, name := range want {
		if !got[v] {
			t.Errorf("migration %s (version %d) was never applied", name, v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("applied %d migrations, have %d files", len(got), len(want))
	}
}

// TestApplyMigrations_AppliesOutOfOrderVersion reproduces the runner's real
// hazard. ApplyMigrations compared each file against MAX(version) already
// recorded, so a migration that had never run was skipped *permanently* once
// any higher version was applied — which is what happens whenever two branches
// merge migrations out of order.
//
// Uses 0027_error_events_recent.sql because it is pure CREATE INDEX IF NOT
// EXISTS, so re-applying it is safe.
func TestApplyMigrations_AppliesOutOfOrderVersion(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()

	const probe = "0027_error_events_recent.sql"
	version, err := parseVersion(probe)
	if err != nil {
		t.Fatalf("parseVersion(%s): %v", probe, err)
	}

	// Simulate "this migration never ran, but later ones did".
	if _, err := db.SQL().ExecContext(ctx,
		`DELETE FROM schema_migrations WHERE version = ?`, version); err != nil {
		t.Fatalf("delete probe row: %v", err)
	}
	var max int
	if err := db.SQL().QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&max); err != nil {
		t.Fatalf("max: %v", err)
	}
	if max <= version {
		t.Fatalf("probe version %d is not below MAX(version) %d — pick a lower migration", version, max)
	}

	if err := db.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}

	var n int
	if err := db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&n); err != nil {
		t.Fatalf("recount: %v", err)
	}
	if n != 1 {
		t.Fatalf("migration %d was skipped because it sorts below MAX(version)=%d", version, max)
	}
}
