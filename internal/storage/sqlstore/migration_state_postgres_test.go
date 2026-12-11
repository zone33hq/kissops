// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore_test

// This file is an external ("_test" suffixed) package rather than the
// white-box "package sqlstore" every other file in this directory uses,
// specifically so it can import internal/storage/postgres — the package that
// actually owns Postgres role/RLS setup — without sqlstore itself depending
// on it. Go compiles both package variants for one directory into a single
// test binary, so this still runs as part of `go test ./internal/storage/sqlstore/...`.

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/zone33hq/kissops/internal/storage/postgres"
)

// TestMigrationStateSucceedsAgainstTheProductionPostgresSplit reproduces the
// exact pool wiring internal/storage/open.go's openPostgres builds for
// Stores.DB — a tenant pool (NOBYPASSRLS, inheriting kissops_app, the role
// migration 0036_rls.sql revokes schema_migrations from) as the DB's db field,
// and the privileged admin pool as its admin field — and asserts MigrationState
// still succeeds against it.
//
// This is the exact call the support bundle's migrations.json collector makes
// against Stores.DB in production. Before appliedVersions switched to Sys(),
// this failed with "permission denied for table schema_migrations": Stores.DB
// runs every query through the tenant pool by default, and 0036_rls.sql
// deliberately revokes all privileges on schema_migrations from kissops_app so
// a tenant-path read fails loudly instead of returning an empty result.
//
// internal/storage/postgres's own conformance fixture (newStores in
// conformance_test.go) does not reproduce this: it calls storage.Open with no
// PostgresAdminURL, so postgres.Open never splits roles and every query runs
// as the raw superuser from KISSOPS_TEST_PG_URL — which bypasses RLS
// entirely and would never have caught this. internal/apptest/postgres.go
// does build the real split, but this task's brief is explicit that
// internal/apptest is off-limits (three other unmerged branches build on it),
// and it cannot be imported from here anyway — apptest depends on
// internal/app, which depends on internal/storage, which depends on
// internal/storage/sqlstore, so importing apptest from a test in this
// directory would be a straightforward import cycle. This test instead builds
// its own minimal, independent two-role split, following the same pattern
// apptest uses (a per-test schema and a per-test login role granted
// membership in kissops_app, rather than logging in as kissops_app itself,
// which is a single cluster-wide role and would race against any other
// suite's concurrent use of the same shared test database).
func TestMigrationStateSucceedsAgainstTheProductionPostgresSplit(t *testing.T) {
	base := os.Getenv("KISSOPS_TEST_PG_URL")
	if base == "" {
		t.Skip("set KISSOPS_TEST_PG_URL (or run `make test-pg`) to exercise the Postgres role split")
	}
	ctx := context.Background()

	schema := fmt.Sprintf("mig_%d", time.Now().UnixNano())
	role := schema + "_app"

	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.ExecContext(ctx, `DROP SCHEMA `+schema+` CASCADE`)
		_, _ = a.ExecContext(ctx, `DROP ROLE IF EXISTS `+role)
	})

	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	adminURL := base + sep + "search_path=" + schema

	// Bootstrap: run migrations once as the superuser (single-role mode, no
	// admin split) so kissops_app/kissops_admin exist and this schema's
	// tables are granted to them — a prerequisite for the GRANT below.
	bootstrap, err := postgres.Open(ctx, adminURL, "", false, false)
	if err != nil {
		t.Fatalf("bootstrap migrate: %v", err)
	}
	if err := bootstrap.Close(); err != nil {
		t.Fatalf("close bootstrap: %v", err)
	}

	if _, err := admin.ExecContext(ctx,
		`CREATE ROLE `+role+` LOGIN PASSWORD 'test' NOBYPASSRLS INHERIT`); err != nil {
		t.Fatalf("create app role: %v", err)
	}
	if _, err := admin.ExecContext(ctx, `GRANT kissops_app TO `+role); err != nil {
		t.Fatalf("grant kissops_app: %v", err)
	}

	appU, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse KISSOPS_TEST_PG_URL: %v", err)
	}
	appU.User = url.UserPassword(role, "test")
	appURL := appU.String() + sep + "search_path=" + schema

	pg, err := postgres.Open(ctx, appURL, adminURL, false, false)
	if err != nil {
		t.Fatalf("postgres.Open (app+admin split): %v", err)
	}
	defer pg.Close()

	// Exactly internal/storage/open.go's openPostgres wiring: stores run on
	// the tenant pool, Sys() routes to the privileged one.
	db := pg.App().WithAdmin(pg.Admin().Raw())

	st, err := db.MigrationState(ctx)
	if err != nil {
		t.Fatalf("MigrationState against the tenant-scoped pool: %v "+
			"(this is the regression appliedVersions's Sys() switch fixes: "+
			"schema_migrations is revoked from kissops_app by 0036_rls.sql)", err)
	}
	if len(st.Embedded) == 0 {
		t.Fatal("no embedded migrations reported")
	}
	if len(st.Missing) != 0 {
		t.Fatalf("fresh database reports gaps: %v", st.Missing)
	}
}
