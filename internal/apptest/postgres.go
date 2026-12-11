// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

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

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/storage"
)

// pgTestURL returns the Postgres URL to test against, skipping the test when
// it isn't set. Mirrors internal/app/pgfixture_test.go's pgTestURL.
func pgTestURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv("KISSOPS_TEST_PG_URL")
	if u == "" {
		t.Skip("set KISSOPS_TEST_PG_URL (or run `make test-pg`) to exercise the Postgres apptest fixture")
	}
	return u
}

// newPostgresApp builds a Container and http.Server backed by a private
// schema + login role on the test database. Port of internal/app/pgfixture_test.go's
// newPGApp: migrate as the privileged owner first (which is also what creates
// the kissops_app role), then create a NOBYPASSRLS login role that only
// inherits it — pointing both pools at the owner would bypass every RLS
// policy and the suite would be green against an unenforced database.
//
// mut, when non-nil, is applied to the assembled Config immediately before
// app.Build — i.e. WithConfig's "applied last" contract.
func newPostgresApp(t *testing.T, mut func(*app.Config)) (*app.Container, *http.Server) {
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
		t.Fatalf("apptest: open admin: %v", err)
	}
	defer admin.Close()
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatalf("apptest: create schema: %v", err)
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
	// grant — a separate Open rather than letting app.Build do it, because the
	// second Open (inside Build) then finds every migration applied and does
	// nothing.
	migrated, err := storage.Open(ctx, storage.Config{
		Backend:     storage.BackendPostgres,
		PostgresURL: adminURL,
	})
	if err != nil {
		t.Fatalf("apptest: migrate: %v", err)
	}
	migrated.Close()

	// INHERIT rather than its own grants: a blanket GRANT here would quietly
	// re-grant whatever a migration deliberately revokes from kissops_app.
	for _, stmt := range []string{
		`DROP ROLE IF EXISTS ` + role,
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'test' NOBYPASSRLS INHERIT`,
		`GRANT kissops_app TO ` + role,
	} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("apptest: %s: %v", stmt, err)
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
		t.Fatalf("apptest: parse KISSOPS_TEST_PG_URL: %v", err)
	}
	adminUser := ""
	if appU.User != nil {
		adminUser = appU.User.Username()
	}
	appU.User = url.UserPassword(role, "test")
	appURL := appU.String() + sep + "search_path=" + schema

	check, err := url.Parse(appURL)
	if err != nil {
		t.Fatalf("apptest: parse constructed app URL: %v", err)
	}
	if check.User == nil || check.User.Username() == adminUser {
		t.Fatalf("apptest: KISSOPS_TEST_PG_URL: app pool URL still carries the admin user %q instead of the scoped role %q — RLS would not be enforced", adminUser, role)
	}

	cfg := app.Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		Backend:                   "postgres",
		PostgresURL:               appURL,
		PostgresAdminURL:          adminURL,
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
		OutboundAllowPrivate:      true,
		// DebugBar (and so storage.Config.Instrument, see wire.go) defaults to
		// the debug-bar test switch (spec D10): the suite proves the
		// recording driver never changes RLS behaviour by running the whole
		// tenant-isolation surface a second time with it on. mut below can
		// still override this, same as every other field.
		DebugBar: os.Getenv("KISSOPS_TEST_PG_INSTRUMENT") == "1",
	}
	if mut != nil {
		mut(&cfg)
	}

	c, err := app.Build(ctx, cfg)
	if err != nil {
		t.Fatalf("apptest: Build(postgres): %v", err)
	}
	t.Cleanup(func() { c.Close() })

	srv, err := app.NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("apptest: NewHTTPServer: %v", err)
	}
	return c, srv
}
