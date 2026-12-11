// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/zone33hq/kissops/internal/storage"
)

// A whole-application fixture on Postgres, for the tests that can only be
// written against a real tenant boundary.
//
// The SQLite fixtures elsewhere in this package cannot stand in. SQLite has no
// row-level security, so on that engine a query that forgets its tenant scope
// returns the rows anyway and every assertion below passes vacuously. These
// tests exist to catch precisely what SQLite cannot express.
//
// The two-role split is the part that is easy to get wrong. Pointing both pools
// at the migration user would connect as the owner of every table — an owner
// bypasses its own policies, so the suite would be green against a database
// with no enforcement at all. So the app pool here logs in as a role that
// inherits kissops_app: not an owner, NOBYPASSRLS, exactly what production
// looks like.

func pgTestURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv("KISSOPS_TEST_PG_URL")
	if u == "" {
		t.Skip("set KISSOPS_TEST_PG_URL (or run `make test-pg`) to exercise the Postgres tenant boundary")
	}
	return u
}

// newPGApp returns a container and the http.Server that NewHTTPServer actually
// builds, both backed by a private schema on the test database.
func newPGApp(t *testing.T, cfg Config) (*Container, *http.Server) {
	t.Helper()
	base := pgTestURL(t)
	ctx := context.Background()

	schema := fmt.Sprintf("a_%d_%s", time.Now().UnixNano(), strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(t.Name())))
	if len(schema) > 55 {
		schema = schema[:55]
	}
	role := schema + "_app"

	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	defer admin.Close()
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_, _ = a.Exec(`REASSIGN OWNED BY ` + role + ` TO postgres`)
		_, _ = a.Exec(`DROP OWNED BY ` + role)
		_, _ = a.Exec(`DROP ROLE IF EXISTS ` + role)
	})

	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	adminURL := base + sep + "search_path=" + schema

	// Migrate first, as the owner. This is also what creates the kissops_app
	// role the login role below inherits from, so it has to happen before the
	// grant — which is why this is a separate Open rather than letting Build do
	// it. The second Open inside Build then finds every migration applied and
	// does nothing.
	migrated, err := storage.Open(ctx, storage.Config{
		Backend:     storage.BackendPostgres,
		PostgresURL: adminURL,
	})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	migrated.Close()

	// INHERIT rather than its own grants: a blanket GRANT here would quietly
	// re-grant the tables migration 0036 deliberately revokes, and the identity
	// tables would stop being unreachable from the tenant path.
	for _, stmt := range []string{
		`DROP ROLE IF EXISTS ` + role,
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'test' NOBYPASSRLS INHERIT`,
		`GRANT kissops_app TO ` + role,
	} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	// strings.Replace on a hardcoded "postgres:test@" prefix is a no-op for
	// any base URL whose credentials don't literally match that substring —
	// the app pool would then silently keep the admin's own connection
	// string and run every test with RLS bypassed (the owner ignores its
	// own policies) while the suite stays green. Parse instead, so the role
	// swap works regardless of how KISSOPS_TEST_PG_URL spells its
	// credentials, and verify the swap actually took before trusting it.
	appU, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse KISSOPS_TEST_PG_URL: %v", err)
	}
	adminUser := ""
	if appU.User != nil {
		adminUser = appU.User.Username()
	}
	appU.User = url.UserPassword(role, "test")
	appURL := appU.String() + sep + "search_path=" + schema

	check, err := url.Parse(appURL)
	if err != nil {
		t.Fatalf("parse constructed app URL: %v", err)
	}
	if check.User == nil || check.User.Username() == adminUser {
		t.Fatalf("KISSOPS_TEST_PG_URL: app pool URL still carries the admin user %q instead of the scoped role %q — RLS would not be enforced", adminUser, role)
	}

	cfg.Backend = "postgres"
	cfg.PostgresURL = appURL
	cfg.PostgresAdminURL = adminURL
	cfg.SQLitePath = ""
	if cfg.CookieSecret == nil {
		cfg.CookieSecret = []byte("01234567890123456789012345678901")
	}
	if cfg.InitAdminEmail == "" {
		cfg.InitAdminEmail = "admin@example.com"
	}
	if cfg.InitAdminPass == "" {
		cfg.InitAdminPass = "test-pass-12345"
	}
	if cfg.SessionDays == 0 {
		cfg.SessionDays = 1
	}
	if cfg.EndpointPerfFlushInterval == 0 {
		cfg.EndpointPerfFlushInterval = 30 * time.Second
	}
	if cfg.DeployMode == "" {
		cfg.DeployMode = "self_hosted"
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = ":0"
	}
	if !cfg.DebugBar {
		// Instrument (wire.go ties storage.Config.Instrument to DebugBar)
		// defaults to the debug-bar test switch (spec D10): the tenant-
		// isolation surface runs a second time with the recording driver on,
		// proving it changes nothing. A caller that explicitly wants
		// DebugBar on for its own reasons already set it above and this
		// leaves it alone.
		cfg.DebugBar = os.Getenv("KISSOPS_TEST_PG_INSTRUMENT") == "1"
	}

	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build(postgres): %v", err)
	}
	t.Cleanup(func() { c.Close() })

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	return c, srv
}
