// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/zone33hq/kissops/internal/debugbar"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage"
	"github.com/zone33hq/kissops/internal/storage/postgres"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// The Postgres suite runs only when a database is pointed at it. `make test`
// stays SQLite-only and needs no Docker; `make test-pg` starts the container in
// docker-compose.test.yml and sets this.
func testURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv("KISSOPS_TEST_PG_URL")
	if u == "" {
		t.Skip("set KISSOPS_TEST_PG_URL (or run `make test-pg`) to exercise the Postgres backend")
	}
	return u
}

// newStores gives each test its own schema rather than its own database:
// ~10ms instead of ~300ms, and search_path travels in the DSN so it is
// per-connection and survives pooling.
func newStores(t *testing.T) (*storage.Stores, string) {
	t.Helper()
	base := testURL(t)
	schema := fmt.Sprintf("t_%d_%s", time.Now().UnixNano(), strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(t.Name())))
	if len(schema) > 60 {
		schema = schema[:60]
	}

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
	})

	url := base
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	url += sep + "search_path=" + schema

	stores, err := storage.Open(context.Background(), storage.Config{
		Backend:     storage.BackendPostgres,
		PostgresURL: url,
		Instrument:  os.Getenv("KISSOPS_TEST_PG_INSTRUMENT") == "1",
	})
	if err != nil {
		t.Fatalf("storage.Open(postgres): %v", err)
	}
	t.Cleanup(func() { stores.Close() })
	return stores, schema
}

func seedOrg(t *testing.T, ctx context.Context, s *storage.Stores, org domain.OrgID) {
	t.Helper()
	now := time.Now().UTC()
	if err := s.Meta.CreateOrg(ctx, &domain.Org{
		ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateOrg %s: %v", org, err)
	}
	if err := s.Meta.CreateProject(ctx, &domain.Project{
		ID: domain.ProjectID("p_" + string(org)), OrgID: org,
		Slug: "web", Name: "web", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateProject %s: %v", org, err)
	}
}

// TestMigrationsApply is the smoke test: the consolidated baseline and the RLS
// migration have to execute, in order, against a real server. A translation
// slip in 700 lines of DDL shows up here and nowhere else.
func TestMigrationsApply(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	if _, err := stores.Meta.ListOrgIDs(ctx); err != nil {
		t.Fatalf("ListOrgIDs after migrate: %v", err)
	}
}

// TestCRUDRoundTrip walks the shared query code against Postgres: the same
// methods, the same SQL, a different dialect. Failures here are rebinding or
// type-mapping bugs.
func TestCRUDRoundTrip(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")

	ctx := tenant.With(context.Background(), "org_a")
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("projects", func(t *testing.T) {
		ps, err := stores.Meta.ListProjects(ctx, "org_a")
		if err != nil {
			t.Fatalf("ListProjects: %v", err)
		}
		if len(ps) != 1 || ps[0].ID != "p_org_a" {
			t.Fatalf("got %+v", ps)
		}
		// dsn_id comes from a sequence on Postgres, not MAX()+1.
		if ps[0].DSNID <= 0 {
			t.Errorf("dsn_id = %d, want a sequence value > 0", ps[0].DSNID)
		}
	})

	t.Run("errors ingest and read back", func(t *testing.T) {
		ev := &domain.ErrorEvent{
			ID: "e_1", OrgID: "org_a", ProjectID: "p_org_a", GroupKey: "gk_1",
			Timestamp: now, Level: "error", Platform: "python",
			Message: "boom", ExcType: "ValueError", ExcValue: "boom",
			StackTrace: []domain.StackFrame{{Function: "f", Filename: "a.py", Lineno: 1}},
		}
		if err := stores.Events.IngestError(ctx, ev); err != nil {
			t.Fatalf("IngestError: %v", err)
		}
		// Replay must be a no-op: this exercises INSERT ... ON CONFLICT DO
		// NOTHING, which is the dialect's rewrite of INSERT OR IGNORE.
		if err := stores.Events.IngestError(ctx, ev); err != nil {
			t.Fatalf("IngestError replay: %v", err)
		}
		g, err := stores.Events.GetErrorGroup(ctx, "org_a", "p_org_a", "gk_1")
		if err != nil {
			t.Fatalf("GetErrorGroup: %v", err)
		}
		if g.EventCount != 1 {
			t.Errorf("event_count = %d after a replay, want 1", g.EventCount)
		}
		n, err := stores.Events.CountErrorsInWindow(ctx, "org_a", "p_org_a",
			now.Add(-time.Hour), now.Add(time.Hour))
		if err != nil || n != 1 {
			t.Errorf("CountErrorsInWindow = %d, err=%v, want 1", n, err)
		}
	})

	t.Run("logs search", func(t *testing.T) {
		if err := stores.Events.IngestLogs(ctx, []domain.LogEvent{{
			OrgID: "org_a", ProjectID: "p_org_a", Category: "app",
			Timestamp: now, Level: "info", Source: "shop", Raw: []byte("hello needle world"),
		}}); err != nil {
			t.Fatalf("IngestLogs: %v", err)
		}
		// The search box does CAST(raw AS TEXT) LIKE. On a bytea column that
		// renders \x68656c6c6f and matches nothing, which is why logs.raw is
		// text in the Postgres schema. This is the assertion that catches it.
		got, err := stores.Events.SearchLogs(ctx, domain.LogQuery{
			OrgID: "org_a", ProjectID: "p_org_a",
			Since: now.Add(-time.Hour), Until: now.Add(time.Hour),
			Search: "needle", Limit: 10,
		})
		if err != nil {
			t.Fatalf("SearchLogs: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("SearchLogs found %d rows for a substring that is present", len(got))
		}
		if string(got[0].Raw) != "hello needle world" {
			t.Errorf("raw round-tripped as %q", got[0].Raw)
		}
	})

	t.Run("ping monitor config and event detail round trip", func(t *testing.T) {
		mon := &domain.PingMonitor{
			ID: "m_cfg", OrgID: "org_a", ProjectID: "p_org_a", Name: "db", Kind: "tcp",
			Config: map[string]string{"host": "db.internal:5432"},
		}
		if err := stores.Meta.UpsertPingMonitor(ctx, mon); err != nil {
			t.Fatalf("UpsertPingMonitor: %v", err)
		}
		got, err := stores.Meta.GetPingMonitor(ctx, "org_a", "m_cfg")
		if err != nil || got.Config["host"] != "db.internal:5432" {
			t.Fatalf("got %+v, %v", got, err)
		}
		ev := &domain.PingEvent{OrgID: "org_a", MonitorID: "m_cfg", Timestamp: now, Status: "fail", Detail: "connection refused"}
		if err := stores.Events.RecordPing(ctx, ev); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
		evs, err := stores.Events.ListPingEventsSince(ctx, "org_a", "m_cfg", now.Add(-time.Hour))
		if err != nil || len(evs) != 1 || evs[0].Detail != "connection refused" {
			t.Fatalf("events = %+v, err=%v", evs, err)
		}
		// Regression for the critical final-review bug: ListActiveMonitors
		// (formerly ListUptimeMonitors) filtered "kind = 'uptime'" in SQL, so
		// this tcp row never reached UptimeDown and a failing one never
		// opened an alert.
		active, err := stores.Meta.ListActiveMonitors(ctx, "org_a")
		if err != nil {
			t.Fatalf("ListActiveMonitors: %v", err)
		}
		found := false
		for _, p := range active {
			if p.ID == "m_cfg" {
				found = true
			}
		}
		if !found {
			t.Errorf("ListActiveMonitors did not list the tcp monitor: %+v", active)
		}
	})

	t.Run("retention prune", func(t *testing.T) {
		old := now.Add(-30 * 24 * time.Hour)
		if err := stores.Events.IngestLogs(ctx, []domain.LogEvent{{
			OrgID: "org_a", ProjectID: "p_org_a", Category: "app",
			Timestamp: old, Level: "info", Source: "shop", Raw: []byte("stale"),
		}}); err != nil {
			t.Fatalf("IngestLogs old: %v", err)
		}
		// Exercises the dialect's ctid-bounded chunked delete.
		n, err := stores.Events.Prune(ctx, domain.RetentionPolicy{
			OrgID: "org_a", AppLogDays: 7,
		}, now)
		if err != nil {
			t.Fatalf("Prune: %v", err)
		}
		if n != 1 {
			t.Errorf("Prune removed %d rows, want 1", n)
		}
	})
}

// --- Row-level security -----------------------------------------------------
//
// These are the tests the whole design exists for. The app already puts
// `org_id = ?` in every tenant query, so a leak test that only checks results
// proves nothing about the policies — it would pass with RLS switched off.
// Each test below is written so that it FAILS if the policy is not doing the
// work.

// newRLSStores builds a schema whose tables are owned by one role and queried
// by another, which is the only configuration in which FORCE ROW LEVEL
// SECURITY means anything: an owner bypasses its own policies.
func newRLSStores(t *testing.T) (appDB *sql.DB, schema string) {
	t.Helper()
	base := testURL(t)
	stores, schema := newStores(t)

	// Seed two tenants through the migrated schema, unscoped.
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")
	seedOrg(t, sys, stores, "org_b")

	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	defer admin.Close()
	// A LOGIN role that is not the owner and cannot bypass RLS.
	// The login role INHERITS kissops_app rather than getting its own grants.
	// That is what production looks like, and it is the only way the migration's
	// REVOKEs on the identity tables reach this connection — a blanket grant
	// here would quietly undo them and make the revoke test vacuous.
	for _, stmt := range []string{
		`DROP ROLE IF EXISTS ` + schema + `_app`,
		`CREATE ROLE ` + schema + `_app LOGIN PASSWORD 'test' NOBYPASSRLS INHERIT`,
		`GRANT kissops_app TO ` + schema + `_app`,
	} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.Exec(`REASSIGN OWNED BY ` + schema + `_app TO postgres`)
		_, _ = a.Exec(`DROP OWNED BY ` + schema + `_app`)
		_, _ = a.Exec(`DROP ROLE IF EXISTS ` + schema + `_app`)
	})

	appURL := strings.Replace(base, "postgres:test@", schema+"_app:test@", 1) +
		"&search_path=" + schema
	db, err := sql.Open("pgx", appURL)
	if err != nil {
		t.Fatalf("open app role: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db, schema
}

// TestEveryOrgIDTableHasForcedRLS is a catalog assertion, not a data one. A
// table added later with an org_id column and no policy is exactly the gap
// nobody notices, so this fails the build rather than waiting for a leak.
func TestEveryOrgIDTableHasForcedRLS(t *testing.T) {
	_, schema := newRLSStores(t)
	admin, err := sql.Open("pgx", testURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	rows, err := admin.Query(`
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' AND a.attnum > 0
		 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')
		 ORDER BY c.relname`, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	var checked int
	for rows.Next() {
		var name string
		var enabled, forced bool
		var policies int
		if err := rows.Scan(&name, &enabled, &forced, &policies); err != nil {
			t.Fatal(err)
		}
		checked++
		if !enabled {
			t.Errorf("%s has an org_id column but ROW LEVEL SECURITY is not enabled", name)
		}
		if !forced {
			t.Errorf("%s has RLS but not FORCE — the table owner would bypass every policy", name)
		}
		if policies == 0 {
			t.Errorf("%s has RLS enabled and no policy, which denies everything", name)
		}
	}
	// 35 tenant tables at the time of writing; assert a floor so a schema that
	// silently loses its org_id columns cannot make this test vacuous.
	if checked < 30 {
		t.Fatalf("only %d org_id tables inspected — the query is not finding them", checked)
	}
}

// TestUnscopedConnectionSeesNothing is the fail-closed property: with no
// app.org_id set, every tenant table must be empty to the app role. This is
// what makes a forgotten scope a zero-row bug instead of a cross-tenant read.
func TestUnscopedConnectionSeesNothing(t *testing.T) {
	app, schema := newRLSStores(t)
	admin, err := sql.Open("pgx", testURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	rows, err := admin.Query(`
		SELECT c.relname FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' AND a.attnum > 0
		 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') ORDER BY c.relname`, schema)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()

	for _, tbl := range tables {
		var n int
		// No set_config first: this is the "someone forgot" path.
		if err := app.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil {
			t.Errorf("%s: %v", tbl, err)
			continue
		}
		if n != 0 {
			t.Errorf("%s leaked %d rows to a session with no tenant scope", tbl, n)
		}
	}
	if len(tables) < 30 {
		t.Fatalf("only %d tables checked", len(tables))
	}
}

// TestScopedSessionSeesOnlyItsOwnOrg is the positive half: with app.org_id set
// to A, org A's rows are visible and org B's are not — enforced by the policy,
// with no WHERE clause anywhere in the query.
func TestScopedSessionSeesOnlyItsOwnOrg(t *testing.T) {
	app, _ := newRLSStores(t)

	conn, err := app.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := context.Background()

	scope := func(org string) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, `SELECT set_config('app.org_id', $1, false)`, org); err != nil {
			t.Fatalf("set scope %s: %v", org, err)
		}
	}

	// Deliberately no `WHERE org_id = ...`: if the policy is not doing the
	// work, both rows come back and this fails.
	count := func() int {
		t.Helper()
		var n int
		if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM projects`).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}

	scope("org_a")
	if n := count(); n != 1 {
		t.Errorf("org_a sees %d projects, want exactly its own 1", n)
	}
	scope("org_b")
	if n := count(); n != 1 {
		t.Errorf("org_b sees %d projects, want exactly its own 1", n)
	}
	scope("org_a")
	var id string
	err = conn.QueryRowContext(ctx, `SELECT id FROM projects`).Scan(&id)
	if err != nil {
		t.Fatalf("select as org_a: %v", err)
	}
	if id != "p_org_a" {
		t.Errorf("org_a sees project %q, want p_org_a", id)
	}
}

// TestWriteCheckRejectsForeignOrg proves WITH CHECK, not just USING: a scoped
// session must not be able to write a row stamped with someone else's org.
// Without WITH CHECK this insert succeeds and creates a row its own author
// cannot then see.
func TestWriteCheckRejectsForeignOrg(t *testing.T) {
	app, _ := newRLSStores(t)
	conn, err := app.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := context.Background()

	if _, err := conn.ExecContext(ctx, `SELECT set_config('app.org_id', 'org_a', false)`); err != nil {
		t.Fatal(err)
	}
	_, err = conn.ExecContext(ctx,
		`INSERT INTO projects (id, org_id, slug, name, created_at)
		 VALUES ('p_evil', 'org_b', 'evil', 'evil', '2026-01-01T00:00:00.000000000Z')`)
	if err == nil {
		t.Fatal("a session scoped to org_a inserted a row owned by org_b")
	}
	if !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("insert failed for the wrong reason: %v", err)
	}
}

// TestRevokedTablesAreUnreachable covers the tables that carry no org_id and
// could not be expressed as a policy: a tenant-path query must fail loudly
// rather than return an empty result that reads like "no data".
func TestRevokedTablesAreUnreachable(t *testing.T) {
	app, _ := newRLSStores(t)
	if _, err := app.Exec(`SELECT set_config('app.org_id', 'org_a', false)`); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"sessions", "magic_links", "storage_profile_runs", "instance_events"} {
		var n int
		err := app.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n)
		if err == nil {
			t.Errorf("%s is readable from the tenant role; the grant should be revoked", tbl)
			continue
		}
		if !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s failed for the wrong reason: %v", tbl, err)
		}
	}
}

// TestBypassRLSRoleSeesEverything is the negative control.
//
// Every test above would also pass against a database with no policies at all,
// if the app happened to be filtering correctly in SQL — which it does. So one
// of them has to be shown failing when the policies are switched off. Here the
// same query runs as a BYPASSRLS role and MUST see both tenants; if it does
// not, the isolation tests above are proving something other than what they
// claim, and the suite is lying.
func TestBypassRLSRoleSeesEverything(t *testing.T) {
	_, schema := newRLSStores(t)
	base := testURL(t)

	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	role := schema + "_bypass"
	for _, stmt := range []string{
		`DROP ROLE IF EXISTS ` + role,
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'test' BYPASSRLS INHERIT`,
		`GRANT kissops_admin TO ` + role,
	} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.Exec(`DROP OWNED BY ` + role)
		_, _ = a.Exec(`DROP ROLE IF EXISTS ` + role)
	})

	url := strings.Replace(base, "postgres:test@", role+":test@", 1) + "&search_path=" + schema
	db, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Scoped to org_a, exactly as the isolation test was — but BYPASSRLS.
	if _, err := db.Exec(`SELECT set_config('app.org_id', 'org_a', false)`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM projects`).Scan(&n); err != nil {
		t.Fatalf("count as bypass role: %v", err)
	}
	if n != 2 {
		t.Fatalf("BYPASSRLS role scoped to org_a saw %d projects, want both tenants' 2 — "+
			"if this is 1, the isolation tests are not measuring the policies", n)
	}
}

// --- Partitioning -----------------------------------------------------------

// TestPruneAcrossPartitionsDeletesOnlyMatchingRows is the regression test for
// the ctid hazard.
//
// The shared chunked delete bounds each statement with
// `ctid IN (SELECT ctid FROM t WHERE ...)`. ctid is a physical row address
// within ONE heap, so on a partitioned table a ctid collected from one
// partition also matches an unrelated row in another — and the delete removes
// rows that never matched the predicate. Spreading rows across several day
// partitions and pruning only the oldest is what surfaces it: with the shared
// implementation, recent rows disappear too.
func TestPruneAcrossPartitionsDeletesOnlyMatchingRows(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")
	seedOrg(t, sys, stores, "org_b")

	ctxA := tenant.With(context.Background(), "org_a")
	ctxB := tenant.With(context.Background(), "org_b")
	now := time.Now().UTC()

	// Several rows per day across the window the partitions cover, for both
	// tenants. Day 0 and -1 must survive; the rest is inside the default
	// partition and older than the cutoff.
	write := func(ctx context.Context, org domain.OrgID, day int, n int) {
		t.Helper()
		batch := make([]domain.LogEvent, 0, n)
		for i := 0; i < n; i++ {
			batch = append(batch, domain.LogEvent{
				OrgID: org, ProjectID: domain.ProjectID("p_" + string(org)), Category: "app",
				Timestamp: now.AddDate(0, 0, -day).Add(time.Duration(i) * time.Second),
				Level:     "info", Source: "shop",
				Raw: []byte(fmt.Sprintf("%s day-%d row-%d", org, day, i)),
			})
		}
		if err := stores.Events.IngestLogs(ctx, batch); err != nil {
			t.Fatalf("IngestLogs %s day-%d: %v", org, day, err)
		}
	}
	for _, d := range []int{0, 1, 20, 40} {
		write(ctxA, "org_a", d, 5)
		write(ctxB, "org_b", d, 5)
	}

	count := func(ctx context.Context, org domain.OrgID) int {
		t.Helper()
		got, err := stores.Events.SearchLogs(ctx, domain.LogQuery{
			OrgID: org, ProjectID: domain.ProjectID("p_" + string(org)),
			Since: now.AddDate(0, 0, -365), Until: now.Add(time.Hour), Limit: 1000,
		})
		if err != nil {
			t.Fatalf("SearchLogs %s: %v", org, err)
		}
		return len(got)
	}

	if got := count(ctxA, "org_a"); got != 20 {
		t.Fatalf("org_a has %d rows before prune, want 20", got)
	}

	// 7-day retention: day 0 and day 1 stay (10 rows), day 20 and 40 go.
	n, err := stores.Events.Prune(ctxA, domain.RetentionPolicy{
		OrgID: "org_a", AppLogDays: 7,
	}, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != 10 {
		t.Errorf("Prune deleted %d rows, want exactly the 10 past the cutoff", n)
	}
	if got := count(ctxA, "org_a"); got != 10 {
		t.Errorf("org_a has %d rows after prune, want the 10 inside retention", got)
	}
	// The other tenant is untouched: its rows share the same partitions.
	if got := count(ctxB, "org_b"); got != 20 {
		t.Errorf("org_b has %d rows after org_a's prune, want all 20 — "+
			"a prune reached across the tenant boundary", got)
	}
}

// insertRawLog writes one logs row with category exactly as given, bypassing
// IngestLogs's normalizer (which folds anything that isn't app/access/audit
// into "app" — see sqlstore/logs.go). It is the only way to put a row in
// logs_other, the LIST partition's DEFAULT leaf, which is where a category
// IngestLogs doesn't yet recognise lands (spec R7).
func insertRawLog(t *testing.T, ctx context.Context, stores *storage.Stores, org domain.OrgID, proj domain.ProjectID, category string, ts time.Time, raw string) {
	t.Helper()
	if _, err := stores.DB.SQL().ExecContext(ctx,
		`INSERT INTO logs (org_id, project_id, category, ts, level, source, raw) VALUES (?, ?, ?, ?, 'info', '', ?)`,
		string(org), string(proj), category, ts.UTC().Format(sqlstore.TimeFmt), raw,
	); err != nil {
		t.Fatalf("insertRawLog: %v", err)
	}
}

// countRows counts org's rows in table, scoped through a tenant context for
// that same org — the only session setting under which RLS lets the read see
// them at all.
func countRows(t *testing.T, stores *storage.Stores, org domain.OrgID, table string) int {
	t.Helper()
	ctx := tenant.With(context.Background(), org)
	var n int
	if err := stores.DB.SQL().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM "+table+" WHERE org_id = ?", string(org)).Scan(&n); err != nil {
		t.Fatalf("count %s for %s: %v", table, org, err)
	}
	return n
}

// mkErrorEvent builds a minimal error event for one org/project. id must be
// unique within a test: error_events' primary key is id.
func mkErrorEvent(id string, org domain.OrgID, proj domain.ProjectID, ts time.Time) *domain.ErrorEvent {
	return &domain.ErrorEvent{
		ID: id, OrgID: org, ProjectID: proj, GroupKey: "g_" + string(org) + "_" + string(proj),
		Timestamp: ts, Level: "error", Platform: "python",
		Message: "boom", ExcType: "KeyError", ExcValue: "boom",
		StackTrace: []domain.StackFrame{{Function: "handle", Filename: "shop/views.py", Lineno: 42}},
	}
}

// TestPostgresPruneHonoursArchiveFloors is the data-loss regression this task
// fixes: postgres.EventStore.Prune ignored p.ArchiveFloors entirely, so with
// the archive enabled a log row could be deleted before the archive ever
// copied it. AccessLogDays=7 alone would delete everything past day -7; the
// floor at day -30 must hold day -20 back while still letting day -40 go.
func TestPostgresPruneHonoursArchiveFloors(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")

	ctx := tenant.With(context.Background(), "org_a")
	now := time.Now().UTC()
	proj := domain.ProjectID("p_org_a")

	for _, days := range []int{40, 20, 2} {
		if err := stores.Events.IngestLogs(ctx, []domain.LogEvent{{
			OrgID: "org_a", ProjectID: proj, Category: "access",
			Timestamp: now.AddDate(0, 0, -days), Level: "info", Source: "shop",
			Raw: []byte(fmt.Sprintf("access day-%d", days)),
		}}); err != nil {
			t.Fatalf("IngestLogs day-%d: %v", days, err)
		}
	}

	pol := domain.RetentionPolicy{
		OrgID: "org_a", AccessLogDays: 7,
		ArchiveFloors: map[string]time.Time{"access": now.AddDate(0, 0, -30)},
	}
	if _, err := stores.Events.Prune(ctx, pol, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	got, err := stores.Events.SearchLogs(ctx, domain.LogQuery{
		OrgID: "org_a", ProjectID: proj,
		Since: now.AddDate(0, 0, -365), Until: now.Add(time.Hour), Limit: 50,
	})
	if err != nil {
		t.Fatalf("SearchLogs: %v", err)
	}
	var days []int
	for _, e := range got {
		days = append(days, int(now.Sub(e.Timestamp).Hours()/24))
	}
	if len(got) != 2 {
		t.Fatalf("logs left = %v (ages in days %v), want 2 (day-20 and day-2 survive the floor)", got, days)
	}
	for _, d := range days {
		if d == 40 {
			t.Errorf("day-40 survived the floor at day-30, want it deleted")
		}
	}
}

// TestPostgresPrunePerProject is Task 1's two-projects-plus-another-org case,
// run against the Postgres backend: project A seeds 3 old + 2 fresh rows per
// table, project B 1 old + 1 fresh, and org_2 1 old row per table that must
// survive org_1's pass untouched.
func TestPostgresPrunePerProject(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_1") // creates p_org_1
	seedOrg(t, sys, stores, "org_2") // creates p_org_2

	ctx1 := tenant.With(context.Background(), "org_1")
	ctx2 := tenant.With(context.Background(), "org_2")
	projA := domain.ProjectID("p_org_1")
	projB := domain.ProjectID("proj_b")
	projC := domain.ProjectID("p_org_2")
	if err := stores.Meta.CreateProject(tenant.AsSystem(context.Background()), &domain.Project{
		ID: projB, OrgID: "org_1", Slug: "proj_b", Name: "proj_b", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateProject proj_b: %v", err)
	}

	now := time.Now().UTC()
	old := now.AddDate(0, 0, -40)
	fresh := now.Add(-1 * time.Hour)

	if err := stores.Events.IngestLogs(ctx1, []domain.LogEvent{
		{OrgID: "org_1", ProjectID: projA, Category: "app", Timestamp: old, Raw: []byte("a-old-1")},
		{OrgID: "org_1", ProjectID: projA, Category: "app", Timestamp: old, Raw: []byte("a-old-2")},
		{OrgID: "org_1", ProjectID: projA, Category: "app", Timestamp: old, Raw: []byte("a-old-3")},
		{OrgID: "org_1", ProjectID: projA, Category: "app", Timestamp: fresh, Raw: []byte("a-new-1")},
		{OrgID: "org_1", ProjectID: projA, Category: "app", Timestamp: fresh, Raw: []byte("a-new-2")},
		{OrgID: "org_1", ProjectID: projB, Category: "app", Timestamp: old, Raw: []byte("b-old-1")},
		{OrgID: "org_1", ProjectID: projB, Category: "app", Timestamp: fresh, Raw: []byte("b-new-1")},
	}); err != nil {
		t.Fatalf("IngestLogs org_1: %v", err)
	}
	if err := stores.Events.IngestLogs(ctx2, []domain.LogEvent{
		{OrgID: "org_2", ProjectID: projC, Category: "app", Timestamp: old, Raw: []byte("c-old-1")},
	}); err != nil {
		t.Fatalf("IngestLogs org_2: %v", err)
	}

	for i, e := range []*domain.ErrorEvent{
		mkErrorEvent("e1", "org_1", projA, old),
		mkErrorEvent("e2", "org_1", projA, old),
		mkErrorEvent("e3", "org_1", projA, old),
		mkErrorEvent("e4", "org_1", projA, fresh),
		mkErrorEvent("e5", "org_1", projA, fresh),
		mkErrorEvent("e6", "org_1", projB, old),
		mkErrorEvent("e7", "org_1", projB, fresh),
	} {
		if err := stores.Events.IngestError(ctx1, e); err != nil {
			t.Fatalf("IngestError e%d: %v", i+1, err)
		}
	}
	if err := stores.Events.IngestError(ctx2, mkErrorEvent("e8", "org_2", projC, old)); err != nil {
		t.Fatalf("IngestError e8: %v", err)
	}

	mkMetric := func(org domain.OrgID, proj domain.ProjectID, ts time.Time, agent string) domain.SystemMetric {
		return domain.SystemMetric{OrgID: org, ProjectID: proj, AgentID: agent, Timestamp: ts}
	}
	if err := stores.Events.IngestMetrics(ctx1, []domain.SystemMetric{
		mkMetric("org_1", projA, old, "m1"),
		mkMetric("org_1", projA, old, "m2"),
		mkMetric("org_1", projA, old, "m3"),
		mkMetric("org_1", projA, fresh, "m4"),
		mkMetric("org_1", projA, fresh, "m5"),
		mkMetric("org_1", projB, old, "m6"),
		mkMetric("org_1", projB, fresh, "m7"),
	}); err != nil {
		t.Fatalf("IngestMetrics org_1: %v", err)
	}
	if err := stores.Events.IngestMetrics(ctx2, []domain.SystemMetric{
		mkMetric("org_2", projC, old, "m8"),
	}); err != nil {
		t.Fatalf("IngestMetrics org_2: %v", err)
	}

	pol := domain.RetentionPolicy{OrgID: "org_1", AppLogDays: 30, ErrorsDays: 30, MetricsDays: 30}
	n, err := stores.Events.Prune(ctx1, pol, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != 12 { // (3+1) logs + (3+1) errors + (3+1) metrics
		t.Fatalf("pruned %d rows, want 12", n)
	}

	if got := countRows(t, stores, "org_1", "logs"); got != 3 { // a-new x2 + b-new x1
		t.Errorf("org_1 logs left = %d, want 3", got)
	}
	if got := countRows(t, stores, "org_2", "logs"); got != 1 {
		t.Errorf("org_2 logs lost: %d, want 1", got)
	}
	if got := countRows(t, stores, "org_1", "error_events"); got != 3 {
		t.Errorf("org_1 errors left = %d, want 3", got)
	}
	if got := countRows(t, stores, "org_2", "error_events"); got != 1 {
		t.Errorf("org_2 errors lost: %d, want 1", got)
	}
	if got := countRows(t, stores, "org_1", "system_metrics"); got != 3 {
		t.Errorf("org_1 metrics left = %d, want 3", got)
	}
	if got := countRows(t, stores, "org_2", "system_metrics"); got != 1 {
		t.Errorf("org_2 metrics lost: %d, want 1", got)
	}
}

// TestPostgresPruneOtherCategory is spec R7 / the "other" category trap on
// Postgres: a row whose category is none of app/access/audit lands in
// logs_other, the LIST partition's DEFAULT leaf, which Prune did not sweep
// before this task. It must go once it is older than the oldest of the three
// category cutoffs, and survive while younger than that even if already
// older than the shortest individual category — exactly the SQLite rule
// (sqlstore.TestPruneDeletesOldUncategorisedLogs).
func TestPostgresPruneOtherCategory(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_1")

	ctx := tenant.With(context.Background(), "org_1")
	proj := domain.ProjectID("p_org_1")
	now := time.Now().UTC()
	pol := domain.RetentionPolicy{OrgID: "org_1", AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30}
	olderThanMax := now.AddDate(0, 0, -31)     // older than max(7,3,30)=30 -> deleted
	betweenAppAndMax := now.AddDate(0, 0, -10) // older than AppLogDays(7), younger than max(30) -> stays

	insertRawLog(t, ctx, stores, "org_1", proj, "custom", olderThanMax, "old custom")
	insertRawLog(t, ctx, stores, "org_1", proj, "custom", betweenAppAndMax, "mid custom")

	n, err := stores.Events.Prune(ctx, pol, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned %d rows, want 1 (only the row older than max(App,Access,Audit))", n)
	}

	got, err := stores.Events.SearchLogs(ctx, domain.LogQuery{
		OrgID: "org_1", ProjectID: proj,
		Since: now.AddDate(0, 0, -365), Until: now.Add(time.Hour), Limit: 50,
	})
	if err != nil {
		t.Fatalf("SearchLogs: %v", err)
	}
	if len(got) != 1 || got[0].Category != "custom" || string(got[0].Raw) != "mid custom" {
		t.Fatalf("after prune got %+v, want exactly the 'mid custom' row surviving", got)
	}
}

// TestPartitionsExistAndAreSecured checks the two things partitioning must not
// get wrong: rows have somewhere to go, and a partition is not a back door.
//
// Postgres does not propagate row-level security from a partitioned parent to
// its partitions. A partition is a table with a name, so without its own policy
// `SELECT * FROM logs_app_20260910` would read every tenant's rows.
func TestPartitionsExistAndAreSecured(t *testing.T) {
	_, schema := newRLSStores(t)
	admin, err := sql.Open("pgx", testURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	rows, err := admin.Query(`
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		  JOIN pg_inherits i ON i.inhrelid = c.oid
		 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')
		 ORDER BY c.relname`, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	var n int
	for rows.Next() {
		var name string
		var enabled, forced bool
		var policies int
		if err := rows.Scan(&name, &enabled, &forced, &policies); err != nil {
			t.Fatal(err)
		}
		n++
		if !enabled || !forced || policies == 0 {
			t.Errorf("partition %s: rls=%v forced=%v policies=%d — "+
				"a partition without its own policy is directly readable by any tenant",
				name, enabled, forced, policies)
		}
	}
	// 9 range parents x (9 seeded days + 1 default) is the floor; the exact
	// number moves with the seeding window.
	if n < 50 {
		t.Fatalf("only %d partitions found — the schema is not partitioned as expected", n)
	}
}

// TestEmptyScopeMatchesNothing is the fail-closed property at its weakest
// point.
//
// TestUnscopedConnectionSeesNothing above opens a fresh session and never sets
// app.org_id, so current_setting returns NULL and every policy is NULL. That is
// not what the driver does. rlsConn.scope sets app.org_id to the EMPTY STRING
// when no tenant is bound (rlsdriver.go), and ” is a value, not an absence —
// so `org_id = current_setting(...)` matches any row whose org_id is also ”.
//
// Such rows exist. RouteTimer.Observe is called with an empty org for
// anonymous requests, and UpsertRouteTimings says so outright: "org_id may be
// ”". So an unscoped tenant-path session reads them, and WITH CHECK lets it
// write ” rows into any tenant table at all.
//
// Both halves below must fail closed. The read half proves the policy does not
// hand over the ” bucket; the write half is the more serious one, because it
// is a session with no tenant inserting into a tenant table.
func TestEmptyScopeMatchesNothing(t *testing.T) {
	app, schema := newRLSStores(t)

	// search_path travels in the DSN, not as a SET: this handle is a pool, and
	// a SET would bind to whichever connection happened to run it.
	adminURL := testURL(t)
	sep := "?"
	if strings.Contains(adminURL, "?") {
		sep = "&"
	}
	admin, err := sql.Open("pgx", adminURL+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// A route timing for an anonymous request, exactly as the app writes them.
	if _, err := admin.Exec(`
		INSERT INTO route_timings_hourly (org_id, route, hour_bucket, sample_count, sum_ms, max_ms)
		VALUES ('', 'GET /login', '2026-09-10T11:00:00Z', 3, 30, 12)`); err != nil {
		t.Fatalf("seed anonymous route timing: %v", err)
	}

	conn, err := app.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := context.Background()

	// This is the driver's unscoped path, reproduced verbatim.
	if _, err := conn.ExecContext(ctx, `SELECT set_config('app.org_id', '', false)`); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM route_timings_hourly`).Scan(&n); err != nil {
		t.Fatalf("count route timings: %v", err)
	}
	if n != 0 {
		t.Errorf("a session with no tenant read %d row(s) from route_timings_hourly — "+
			"org_id = '' is a matchable value, so the empty scope is not fail-closed", n)
	}

	// route_timings_hourly for the write half, because its org_id carries no
	// foreign key to orgs. On a table that has one, an '' insert is stopped by
	// the FK before the policy is ever consulted — which looks like a refusal
	// while proving nothing about RLS.
	_, err = conn.ExecContext(ctx, `
		INSERT INTO route_timings_hourly (org_id, route, hour_bucket, sample_count, sum_ms, max_ms)
		VALUES ('', 'GET /planted', '2026-09-10T12:00:00Z', 1, 1, 1)`)
	if err == nil {
		t.Fatal("a session with no tenant inserted a row into route_timings_hourly")
	}
	if !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("insert failed for the wrong reason: %v", err)
	}
}

// TestEveryTenantPolicyUsesTheSharedPredicate is what stops 0037 from being a
// migration that looked like it worked.
//
// Recreating the policies that exist at migration time is the easy half. The
// hard half is kissops_secure_partition, the stored function the partition
// maintainer calls every hour: if it still carried the raw
// `current_setting('app.org_id', true)` comparison, every partition minted
// after the migration would be born with the empty-string hole, and the fix
// would decay silently as the days rolled forward.
//
// So this mints partitions well past the ones the baseline seeded, then asserts
// that EVERY tenant_isolation policy in the schema — parents and partitions
// alike — routes through kissops_current_org() and none compares against
// current_setting directly.
func TestEveryTenantPolicyUsesTheSharedPredicate(t *testing.T) {
	_, schema := newRLSStores(t)

	base := testURL(t)
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	admin, err := sql.Open("pgx", base+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	// Further out than the baseline seeded, so these partitions can only have
	// come from the function as it stands now.
	if _, err := admin.Exec(`SELECT kissops_ensure_partitions(30, 1)`); err != nil {
		t.Fatalf("ensure partitions: %v", err)
	}

	rows, err := admin.Query(`
		SELECT c.relname,
		       coalesce(pg_get_expr(p.polqual, p.polrelid), ''),
		       coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '')
		  FROM pg_policy p
		  JOIN pg_class c ON c.oid = p.polrelid
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = $1
		 ORDER BY c.relname`, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	var checked int
	for rows.Next() {
		var name, using, check string
		if err := rows.Scan(&name, &using, &check); err != nil {
			t.Fatal(err)
		}
		checked++
		for _, expr := range []struct{ kind, sql string }{{"USING", using}, {"WITH CHECK", check}} {
			if expr.sql == "" {
				continue
			}
			if strings.Contains(expr.sql, "current_setting") {
				t.Errorf("%s %s compares against current_setting directly: %s — "+
					"app.org_id is '' when unscoped, so this matches the '' bucket",
					name, expr.kind, expr.sql)
			}
			if !strings.Contains(expr.sql, "kissops_current_org") {
				t.Errorf("%s %s does not use the shared predicate: %s", name, expr.kind, expr.sql)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// 36 parents plus several hundred partitions. A floor well above the
	// parent count proves the partitions were actually inspected.
	if checked < 200 {
		t.Fatalf("only %d policies inspected — the partitions are not being reached", checked)
	}
}

// newEnforcedStores is newStores with the tenant boundary actually switched on.
//
// newStores connects as the migration user, which OWNS every table and is a
// superuser besides — an owner bypasses its own policies, so any test built on
// it exercises the WHERE clauses in the query code and nothing else. That is
// worth having, and it is what the CRUD tests want, but it cannot prove
// anything about row-level security and quietly passes when the policies are
// wrong.
//
// This wires the stores through a login role that merely inherits kissops_app:
// not an owner, NOBYPASSRLS. Same shape as production, and the same shape as
// newRLSStores — except that this returns the domain stores rather than a raw
// *sql.DB, so a test can exercise real store methods against a real policy.
func newEnforcedStores(t *testing.T) (*storage.Stores, string) {
	t.Helper()
	base := testURL(t)
	ctx := context.Background()

	schema := fmt.Sprintf("e_%d_%s", time.Now().UnixNano(), strings.Map(func(r rune) rune {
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

	// Migrate as the owner first: this is what creates kissops_app, which the
	// login role below has to inherit from.
	migrated, err := storage.Open(ctx, storage.Config{
		Backend:     storage.BackendPostgres,
		PostgresURL: adminURL,
	})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	migrated.Close()

	for _, stmt := range []string{
		`DROP ROLE IF EXISTS ` + role,
		`CREATE ROLE ` + role + ` LOGIN PASSWORD 'test' NOBYPASSRLS INHERIT`,
		`GRANT kissops_app TO ` + role,
	} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	stores, err := storage.Open(ctx, storage.Config{
		Backend:          storage.BackendPostgres,
		PostgresURL:      strings.Replace(base, "postgres:test@", role+":test@", 1) + sep + "search_path=" + schema,
		PostgresAdminURL: adminURL,
		Instrument:       os.Getenv("KISSOPS_TEST_PG_INSTRUMENT") == "1",
	})
	if err != nil {
		t.Fatalf("storage.Open(enforced): %v", err)
	}
	t.Cleanup(func() { stores.Close() })
	return stores, schema
}

// TestSecondOrgCanCreateItsFirstProject is a cross-tenant collision, not a
// leak, and it is the reason a boundary needs testing in both directions.
//
// CreateProject assigns dsn_id as (SELECT COALESCE(MAX(dsn_id), 0) + 1 FROM
// projects). That subquery is a tenant-path read, so row-level security scopes
// it to the caller's own org — while idx_projects_dsn_id is unique across the
// whole install. The first org gets 1. The second org, seeing none of the
// first's rows, also computes 1, and the insert dies on the unique index.
//
// The practical effect on Postgres is that no organisation after the first can
// ever create its first project. The comment on CreateProject explains it
// relies on SetMaxOpenConns(1) to serialise writers, which is a SQLite fact:
// this pool has 25 connections, so even without RLS two concurrent creates
// race for the same number.
func TestSecondOrgCanCreateItsFirstProject(t *testing.T) {
	stores, _ := newEnforcedStores(t)
	sys := tenant.AsSystem(context.Background())
	now := time.Now().UTC()

	for _, org := range []domain.OrgID{"org_a", "org_b"} {
		if err := stores.Meta.CreateOrg(sys, &domain.Org{
			ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrg %s: %v", org, err)
		}
	}

	first := &domain.Project{ID: "p_a", OrgID: "org_a", Slug: "web", Name: "web", CreatedAt: now}
	if err := stores.Meta.CreateProject(tenant.With(context.Background(), "org_a"), first); err != nil {
		t.Fatalf("CreateProject for the first org: %v", err)
	}

	second := &domain.Project{ID: "p_b", OrgID: "org_b", Slug: "web", Name: "web", CreatedAt: now}
	if err := stores.Meta.CreateProject(tenant.With(context.Background(), "org_b"), second); err != nil {
		t.Fatalf("CreateProject for the second org: %v — "+
			"dsn_id is computed from a tenant-scoped MAX() but is unique install-wide", err)
	}

	if first.DSNID == second.DSNID {
		t.Errorf("both orgs were assigned dsn_id %d; DSNs must be distinct install-wide", first.DSNID)
	}
	if second.DSNID <= 0 {
		t.Errorf("second org's dsn_id = %d, want a positive value", second.DSNID)
	}
}

// TestDeployMarkersAndSnooze runs the deploy-marker storage on Postgres: the
// release merge (deploys table + error_events), the extend-only snooze, and
// tenant isolation under enforced RLS.
func TestDeployMarkersAndSnooze(t *testing.T) {
	stores, _ := newEnforcedStores(t)
	sys := tenant.AsSystem(context.Background())
	now := time.Now().UTC().Truncate(time.Microsecond)

	for _, org := range []domain.OrgID{"org_a", "org_b"} {
		if err := stores.Meta.CreateOrg(sys, &domain.Org{ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now}); err != nil {
			t.Fatalf("CreateOrg %s: %v", org, err)
		}
		if err := stores.Meta.CreateProject(tenant.With(context.Background(), org), &domain.Project{
			ID: domain.ProjectID("p_" + string(org)), OrgID: org, Slug: "web", Name: "web", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject %s: %v", org, err)
		}
	}
	a := tenant.With(context.Background(), "org_a")
	b := tenant.With(context.Background(), "org_b")
	since := now.Add(-24 * time.Hour)

	for _, d := range []*domain.Deploy{
		{OrgID: "org_a", ProjectID: "p_org_a", Release: "v1", DeployedAt: now.Add(-1 * time.Hour)},
		{OrgID: "org_a", ProjectID: "p_org_a", Release: "v1", DeployedAt: now.Add(-3 * time.Hour)},
		{OrgID: "org_a", ProjectID: "p_org_a", Release: "", DeployedAt: now.Add(-2 * time.Hour)},
	} {
		if err := stores.Meta.RecordDeploy(a, d); err != nil {
			t.Fatalf("RecordDeploy: %v", err)
		}
	}
	// An error with release v1 earlier than every deploy: the error time wins.
	if err := stores.Events.IngestError(a, &domain.ErrorEvent{
		ID: "e1", OrgID: "org_a", ProjectID: "p_org_a", GroupKey: "g1", Timestamp: now.Add(-4 * time.Hour),
		Level: "error", Platform: "python", Message: "boom", ExcType: "KeyError", ExcValue: "boom",
		Release: "v1",
	}); err != nil {
		t.Fatalf("IngestError: %v", err)
	}

	got, err := stores.Events.ListProjectReleases(a, "org_a", "p_org_a", since, 10)
	if err != nil {
		t.Fatalf("ListProjectReleases: %v", err)
	}
	if len(got) != 2 || got[0].Release != "deploy" || !got[0].Unnamed || got[1].Release != "v1" || got[1].Unnamed {
		t.Fatalf("got %+v, want [unnamed deploy, v1]", got)
	}
	if !got[1].FirstSeenAt.Equal(now.Add(-4 * time.Hour)) {
		t.Errorf("v1 at %v, want the earliest (error) time", got[1].FirstSeenAt)
	}

	if other, err := stores.Events.ListProjectReleases(b, "org_b", "p_org_b", since, 10); err != nil || len(other) != 0 {
		t.Fatalf("org_b sees %+v err=%v", other, err)
	}
	if leak, err := stores.Events.ListProjectReleases(b, "org_a", "p_org_a", since, 10); err != nil || len(leak) != 0 {
		t.Fatalf("org_b scope reads org_a: %+v err=%v", leak, err)
	}

	snoozed := func(ctx context.Context, org domain.OrgID) *time.Time {
		p, err := stores.Meta.GetProject(ctx, org, domain.ProjectID("p_"+string(org)))
		if err != nil {
			t.Fatalf("GetProject: %v", err)
		}
		return p.SnoozedUntil
	}
	extend := func(d time.Duration) {
		if err := stores.Meta.ExtendProjectSnooze(a, "org_a", "p_org_a", now.Add(d)); err != nil {
			t.Fatalf("ExtendProjectSnooze: %v", err)
		}
	}
	extend(5 * time.Minute)
	if s := snoozed(a, "org_a"); s == nil || !s.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("set: %v", s)
	}
	extend(20 * time.Minute)
	if s := snoozed(a, "org_a"); s == nil || !s.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("extend: %v", s)
	}
	extend(2 * time.Minute)
	if s := snoozed(a, "org_a"); s == nil || !s.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("shortened: %v", s)
	}
	// org_b's scope cannot touch org_a's project.
	if err := stores.Meta.ExtendProjectSnooze(b, "org_a", "p_org_a", now.Add(time.Hour)); err != nil {
		t.Logf("cross-org extend: %v", err)
	}
	if s := snoozed(a, "org_a"); s == nil || !s.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("cross-org extend changed org_a: %v", s)
	}
	if s := snoozed(b, "org_b"); s != nil {
		t.Fatalf("org_b snoozed: %v", s)
	}
}

// TestInstanceEventsOnPostgres rounds-trips the instance error log on
// Postgres: coalescing and counting must behave the same as on SQLite, and
// TestRevokedTablesAreUnreachable above already proves the tenant role cannot
// reach this table at all.
func TestInstanceEventsOnPostgres(t *testing.T) {
	stores, _ := newStores(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	evs := []domain.InstanceEvent{
		{Level: "ERROR", Site: "a.go:1", Msg: "boom", At: now.Add(-time.Minute)},
		{Level: "ERROR", Site: "a.go:1", Msg: "boom", At: now.Add(-30 * time.Second)},
	}
	if err := stores.Meta.RecordInstanceEvents(ctx, evs, now); err != nil {
		t.Fatalf("RecordInstanceEvents: %v", err)
	}
	got, err := stores.Meta.ListInstanceEvents(ctx, now, "ERROR")
	if err != nil || len(got) != 1 || got[0].Repeats != 2 {
		t.Fatalf("got %+v, %v; want one coalesced row with repeats=2", got, err)
	}
	if n, err := stores.Meta.CountInstanceErrorsSince(ctx, time.Time{}, now); err != nil || n != 1 {
		t.Fatalf("CountInstanceErrorsSince = %d, %v; want 1", n, err)
	}
}

// TestInstanceEventsTrimOnPostgres is the Postgres half of
// TestInstanceEventsTrimToKeepAndMaxAge (sqlstore package, SQLite): the
// `NOT IN (SELECT ... LIMIT ?)` trim and the MaxAge cutoff are the same SQL
// text on both engines, but nothing had exercised them against a real
// Postgres server until now.
func TestInstanceEventsTrimOnPostgres(t *testing.T) {
	stores, _ := newStores(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

	old := domain.InstanceEvent{
		Level: "ERROR", Site: "old.go:1", Msg: "ancient",
		At: now.Add(-domain.InstanceEventsMaxAge - time.Hour),
	}
	batch := []domain.InstanceEvent{old}
	for i := 0; i < domain.InstanceEventsKeep+20; i++ {
		batch = append(batch, domain.InstanceEvent{
			Level: "WARN", Site: fmt.Sprintf("s.go:%d", i), Msg: "distinct",
			At: now.Add(-time.Duration(i) * time.Minute),
		})
	}
	if err := stores.Meta.RecordInstanceEvents(ctx, batch, now); err != nil {
		t.Fatalf("RecordInstanceEvents: %v", err)
	}

	got, err := stores.Meta.ListInstanceEvents(ctx, now, "")
	if err != nil {
		t.Fatalf("ListInstanceEvents: %v", err)
	}
	if len(got) != domain.InstanceEventsKeep {
		t.Fatalf("%d rows, want %d", len(got), domain.InstanceEventsKeep)
	}
	for _, e := range got {
		if e.Msg == "ancient" {
			t.Fatal("a row older than 30 days survived")
		}
	}

	// Unscoped by design — instance-wide: the server's own log, not a
	// tenant's. The direct count has to go through the privileged pool: the
	// tenant role has no grant on instance_events at all (see
	// TestRevokedTablesAreUnreachable), so this is also the only handle that
	// can see the table.
	var n int
	if err := stores.DB.Sys().QueryRowContext(ctx, `SELECT count(*) FROM instance_events`).Scan(&n); err != nil || n != domain.InstanceEventsKeep {
		t.Fatalf("table holds %d rows (%v), want exactly %d: the trim must delete, not just hide", n, err, domain.InstanceEventsKeep)
	}
}

// --- DropExpiredPartitions (spec 2026-10-07-retention-prune-and-partition-drop,
// Task 4, R7-R11) ---

// ensurePartitions seeds ahead/behind days of day partitions through
// kissops_ensure_partitions, the same function the production maintenance
// worker calls, so DropExpiredPartitions is exercised against partitions
// shaped exactly like the real ones.
func ensurePartitions(t *testing.T, ctx context.Context, stores *storage.Stores, ahead, behind int) {
	t.Helper()
	if _, err := stores.DB.Sys().ExecContext(ctx, `SELECT kissops_ensure_partitions(?, ?)`, ahead, behind); err != nil {
		t.Fatalf("kissops_ensure_partitions(%d, %d): %v", ahead, behind, err)
	}
}

// pgToday is the server's own current_date, UTC midnight. The day arithmetic
// below anchors on this rather than the test process's clock, because
// kissops_ensure_partitions names partitions from the server's current_date —
// a mismatch between that and a locally-computed "today" would make every
// offset below silently wrong without ever failing loudly.
func pgToday(t *testing.T, ctx context.Context, stores *storage.Stores) time.Time {
	t.Helper()
	var s string
	if err := stores.DB.Sys().QueryRowContext(ctx, `SELECT to_char(current_date, 'YYYY-MM-DD')`).Scan(&s); err != nil {
		t.Fatalf("current_date: %v", err)
	}
	d, err := time.ParseInLocation("2006-01-02", s, time.UTC)
	if err != nil {
		t.Fatalf("parse current_date %q: %v", s, err)
	}
	return d
}

// partitionExists reports whether name resolves to a real relation under the
// test's schema — to_regclass follows search_path, same as the DROP TABLE
// DropExpiredPartitions issues.
func partitionExists(t *testing.T, ctx context.Context, stores *storage.Stores, name string) bool {
	t.Helper()
	var exists sql.NullString
	if err := stores.DB.Sys().QueryRowContext(ctx, `SELECT to_regclass(?)::text`, name).Scan(&exists); err != nil {
		t.Fatalf("to_regclass(%s): %v", name, err)
	}
	return exists.Valid
}

func leafName(parent string, day time.Time) string {
	return parent + "_" + day.Format("20060102")
}

// TestDropExpiredPartitionsDropsPastCeilingAndMargin is the base case: a day
// whose end falls at or before now - ceiling - 1 (R7's one-day margin) goes;
// a day still inside the window stays.
func TestDropExpiredPartitionsDropsPastCeilingAndMargin(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 7, 60)
	today := pgToday(t, ctx, stores)

	dropped, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"error_events": 7}, nil, today)
	if err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}
	if dropped == 0 {
		t.Fatal("want at least one partition dropped")
	}

	// Ends at or before today-8: gone. today-9's day ends exactly at today-8.
	for _, daysBack := range []int{9, 20, 59} {
		name := leafName("error_events", today.AddDate(0, 0, -daysBack))
		if partitionExists(t, ctx, stores, name) {
			t.Errorf("%s still exists, want dropped", name)
		}
	}
	// today-8 (ends today-7) and today-7 (ends today-6) are still inside the
	// window: now - ceiling - 1 = today-8, and only a day ending AT OR BEFORE
	// that is droppable.
	for _, daysBack := range []int{8, 7, 0} {
		name := leafName("error_events", today.AddDate(0, 0, -daysBack))
		if !partitionExists(t, ctx, stores, name) {
			t.Errorf("%s was dropped, want kept (inside the retention window)", name)
		}
	}
}

// TestDropExpiredPartitionsZeroCeilingNeverDrops is review focus 1: a
// configured ceiling of exactly 0 must mean "never drop", the same as the
// key being absent, never "drop everything".
func TestDropExpiredPartitionsZeroCeilingNeverDrops(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 7, 60)
	today := pgToday(t, ctx, stores)

	dropped, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"error_events": 0}, nil, today)
	if err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}
	if dropped != 0 {
		t.Errorf("dropped %d partitions, want 0 for a zero ceiling", dropped)
	}
	oldest := leafName("error_events", today.AddDate(0, 0, -59))
	if !partitionExists(t, ctx, stores, oldest) {
		t.Errorf("%s was dropped despite a zero ceiling", oldest)
	}
}

// TestDropExpiredPartitionsMissingCeilingNeverDrops: a parent absent from the
// ceilings map gets no special-cased zero value — it is treated exactly like
// ceilings["error_events"] = 0 above.
func TestDropExpiredPartitionsMissingCeilingNeverDrops(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 7, 60)
	today := pgToday(t, ctx, stores)

	dropped, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"system_metrics": 7}, nil, today) // error_events absent
	if err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}
	oldest := leafName("error_events", today.AddDate(0, 0, -59))
	if !partitionExists(t, ctx, stores, oldest) {
		t.Errorf("%s was dropped, want kept — error_events has no ceiling entry", oldest)
	}
	_ = dropped // system_metrics may legitimately drop; only error_events is under test
}

// TestDropExpiredPartitionsNeverDropsDefault is R10: the DEFAULT partition
// never parses as "<parent>_YYYYMMDD" and must survive any ceiling, however
// aggressive.
func TestDropExpiredPartitionsNeverDropsDefault(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 7, 60)
	today := pgToday(t, ctx, stores)

	if _, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"error_events": 1}, nil, today); err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}
	if !partitionExists(t, ctx, stores, "error_events_default") {
		t.Error("error_events_default was dropped — defaults must never be dropped (R10)")
	}
}

// TestDropExpiredPartitionsArchiveHold is review focus 3: a log day only
// drops once every org's archive floor for that category is past the day's
// end (R8).
func TestDropExpiredPartitionsArchiveHold(t *testing.T) {
	t.Run("partial hold keeps the held days, lets older days go", func(t *testing.T) {
		stores, _ := newStores(t)
		ctx := tenant.AsSystem(context.Background())
		ensurePartitions(t, ctx, stores, 7, 60)
		today := pgToday(t, ctx, stores)

		held := today.AddDate(0, 0, -20) // the archive has copied everything before this
		if _, err := stores.Events.DropExpiredPartitions(ctx,
			map[string]int{"logs_access": 7},
			map[string]time.Time{"access": held},
			today); err != nil {
			t.Fatalf("DropExpiredPartitions: %v", err)
		}

		olderThanFloor := leafName("logs_access", today.AddDate(0, 0, -25))
		if partitionExists(t, ctx, stores, olderThanFloor) {
			t.Errorf("%s survives, want dropped (older than the archive floor)", olderThanFloor)
		}
		heldByFloor := leafName("logs_access", today.AddDate(0, 0, -15))
		if !partitionExists(t, ctx, stores, heldByFloor) {
			t.Errorf("%s was dropped, want held — the archive has not copied it yet", heldByFloor)
		}
	})

	t.Run("HoldAll blocks every drop in the category", func(t *testing.T) {
		stores, _ := newStores(t)
		ctx := tenant.AsSystem(context.Background())
		ensurePartitions(t, ctx, stores, 7, 60)
		today := pgToday(t, ctx, stores)

		dropped, err := stores.Events.DropExpiredPartitions(ctx,
			map[string]int{"logs_access": 7},
			map[string]time.Time{"access": domain.HoldAll},
			today)
		if err != nil {
			t.Fatalf("DropExpiredPartitions: %v", err)
		}
		if dropped != 0 {
			t.Errorf("dropped %d partitions, want 0 — HoldAll must hold back every day", dropped)
		}
		oldest := leafName("logs_access", today.AddDate(0, 0, -59))
		if !partitionExists(t, ctx, stores, oldest) {
			t.Error("the oldest logs_access partition was dropped despite HoldAll")
		}
	})
}

// TestDropExpiredPartitionsLogsOtherFollowsEarliestHold: logs_other carries
// no category of its own, so R8 holds it to the earliest (most restrictive)
// of the three category floors that are present.
func TestDropExpiredPartitionsLogsOtherFollowsEarliestHold(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 7, 60)
	today := pgToday(t, ctx, stores)

	holds := map[string]time.Time{
		"app":    today.AddDate(0, 0, -5),
		"access": today.AddDate(0, 0, -30),
		"audit":  today.AddDate(0, 0, -40), // earliest: logs_other follows this one
	}
	if _, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"logs_other": 7}, holds, today); err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}

	heldByAudit := leafName("logs_other", today.AddDate(0, 0, -35))
	if !partitionExists(t, ctx, stores, heldByAudit) {
		t.Errorf("%s was dropped, want held — logs_other follows the earliest (audit) hold", heldByAudit)
	}
	olderThanAudit := leafName("logs_other", today.AddDate(0, 0, -45))
	if partitionExists(t, ctx, stores, olderThanAudit) {
		t.Errorf("%s survives, want dropped — older than even the earliest hold", olderThanAudit)
	}
}

// TestDropExpiredPartitionsRollsUpTransactionsBeforeDropping is R9: a
// transaction_events day is rolled up into transaction_rollup_hourly before
// its partition is dropped, so the hourly aggregate survives even though the
// raw row is gone.
func TestDropExpiredPartitionsRollsUpTransactionsBeforeDropping(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")
	ensurePartitions(t, sys, stores, 7, 60)
	today := pgToday(t, sys, stores)

	ctx := tenant.With(context.Background(), "org_a")
	proj := domain.ProjectID("p_org_a")
	old := today.AddDate(0, 0, -20).Add(6 * time.Hour)

	if err := stores.Events.IngestTransaction(ctx, &domain.TransactionEvent{
		ID: "tx1", OrgID: "org_a", ProjectID: proj, Name: "GET /x",
		Method: "GET", StatusCode: 200, DurationMs: 50, Hits: 1,
		Timestamp: old,
	}); err != nil {
		t.Fatalf("IngestTransaction: %v", err)
	}

	if _, err := stores.Events.DropExpiredPartitions(sys,
		map[string]int{"transaction_events": 7}, nil, today); err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}

	leaf := leafName("transaction_events", today.AddDate(0, 0, -20))
	if partitionExists(t, sys, stores, leaf) {
		t.Fatalf("%s still exists after drop", leaf)
	}

	trunc := old.UTC().Truncate(time.Hour)
	hourBucket := fmt.Sprintf("%04d-%02d-%02dT%02d:00:00Z",
		trunc.Year(), int(trunc.Month()), trunc.Day(), trunc.Hour())
	var hits int64
	if err := stores.DB.Sys().QueryRowContext(sys,
		`SELECT hits FROM transaction_rollup_hourly WHERE org_id = ? AND project_id = ? AND name = ? AND hour_bucket = ?`,
		"org_a", string(proj), "GET /x", hourBucket).Scan(&hits); err != nil {
		t.Fatalf("rollup row missing for hour %s: %v", hourBucket, err)
	}
	if hits != 1 {
		t.Errorf("rolled-up hits = %d, want 1", hits)
	}
}

// TestDropExpiredPartitionsSkipsLockedPartition is review focus 4: a
// partition another transaction is reading must be skipped, not fatal to the
// pass, and retried next time (R11).
func TestDropExpiredPartitionsSkipsLockedPartition(t *testing.T) {
	stores, schema := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 7, 60)
	today := pgToday(t, ctx, stores)

	locked := leafName("error_events", today.AddDate(0, 0, -20))
	other := leafName("error_events", today.AddDate(0, 0, -21))

	base := testURL(t)
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	lockConn, err := sql.Open("pgx", base+sep+"search_path="+schema)
	if err != nil {
		t.Fatalf("open lock connection: %v", err)
	}
	defer lockConn.Close()
	lockTx, err := lockConn.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	if _, err := lockTx.ExecContext(context.Background(),
		`LOCK TABLE `+locked+` IN ACCESS SHARE MODE`); err != nil {
		t.Fatalf("lock %s: %v", locked, err)
	}

	start := time.Now()
	dropped, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"error_events": 7}, nil, today)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DropExpiredPartitions: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Errorf("DropExpiredPartitions took %s, want well under the 10s budget", elapsed)
	}
	if dropped == 0 {
		t.Error("want the other, unlocked partitions still dropped")
	}
	if !partitionExists(t, ctx, stores, locked) {
		t.Errorf("%s was dropped while locked — a skip is not a failure, but it must not drop anyway", locked)
	}
	if partitionExists(t, ctx, stores, other) {
		t.Errorf("%s still exists, want dropped — it was never locked", other)
	}

	if err := lockTx.Rollback(); err != nil {
		t.Fatalf("release lock: %v", err)
	}

	if _, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"error_events": 7}, nil, today); err != nil {
		t.Fatalf("DropExpiredPartitions (second pass): %v", err)
	}
	if partitionExists(t, ctx, stores, locked) {
		t.Errorf("%s still exists after the lock was released", locked)
	}
}

// TestDropExpiredPartitionsSurvivesAConcurrentlyDroppedLeaf is the final-
// review fix: the leaf list is read once per parent, moments before the
// per-leaf DROP TABLE statements run, so something else (another pass, an
// operator, a future caller) can drop one of those leaves first. That must
// not abort the rest of the pass's drops.
//
// postgres.SetBeforeLeafDropForTest reproduces the race deterministically: it
// drops the chosen leaf out-of-band at the exact point DropExpiredPartitions
// is about to drop it itself, rather than hoping two real concurrent passes
// collide in time.
func TestDropExpiredPartitionsSurvivesAConcurrentlyDroppedLeaf(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())
	ensurePartitions(t, ctx, stores, 1, 7)
	today := pgToday(t, ctx, stores)

	// Three droppable leaves at ceiling 3 (cutoff = today-4): today-5, -6, -7.
	// ORDER BY relname processes the oldest (smallest YYYYMMDD) first, so
	// today-7 is the first leaf DropExpiredPartitions will try to drop.
	victim := leafName("error_events", today.AddDate(0, 0, -7))
	survivorA := leafName("error_events", today.AddDate(0, 0, -6))
	survivorB := leafName("error_events", today.AddDate(0, 0, -5))

	postgres.SetBeforeLeafDropForTest(func(leaf string) {
		if leaf != victim {
			return
		}
		if _, err := stores.DB.Sys().ExecContext(ctx, `DROP TABLE `+victim); err != nil {
			t.Fatalf("simulate concurrent drop of %s: %v", victim, err)
		}
	})
	t.Cleanup(func() { postgres.SetBeforeLeafDropForTest(nil) })

	dropped, err := stores.Events.DropExpiredPartitions(ctx,
		map[string]int{"error_events": 3}, nil, today)
	if err != nil {
		t.Fatalf("DropExpiredPartitions: %v, want nil — a leaf gone by the time its own DROP TABLE runs must not abort the pass", err)
	}
	if dropped != 3 {
		t.Errorf("dropped = %d, want 3 — the concurrently-vanished leaf still counts (it was on the list this pass read), plus the two survivors", dropped)
	}
	if partitionExists(t, ctx, stores, victim) {
		t.Errorf("%s still exists — it should have been dropped out-of-band", victim)
	}
	for _, leaf := range []string{survivorA, survivorB} {
		if partitionExists(t, ctx, stores, leaf) {
			t.Errorf("%s still exists, want dropped — the pass must continue past the vanished leaf", leaf)
		}
	}
}

// TestPartitionParentsMatchesTheDatabaseFunction is the drift guard: Go's
// partitionParents (drop.go) is a hand-spelled copy of
// kissops_partition_parents() (0035_baseline.sql) because DropExpiredPartitions
// needs the list in Go, not SQL, to drive its loop. A migration that adds or
// renames a partitioned parent and forgets the Go side would otherwise just
// silently never drop (or drop the wrong) partitions — this test fails loudly
// instead, comparing both as sets so declaration order on either side is free
// to differ.
func TestPartitionParentsMatchesTheDatabaseFunction(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.AsSystem(context.Background())

	rows, err := stores.DB.Sys().QueryContext(ctx, `SELECT unnest(kissops_partition_parents())`)
	if err != nil {
		t.Fatalf("query kissops_partition_parents(): %v", err)
	}
	defer rows.Close()
	var dbParents []string
	for rows.Next() {
		var parent string
		if err := rows.Scan(&parent); err != nil {
			t.Fatalf("scan: %v", err)
		}
		dbParents = append(dbParents, parent)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	goParents := append([]string(nil), postgres.PartitionParentsForTest...)
	sort.Strings(goParents)
	sort.Strings(dbParents)
	if !reflect.DeepEqual(goParents, dbParents) {
		t.Fatalf("Go partitionParents = %v, want the same set as kissops_partition_parents() = %v", goParents, dbParents)
	}
}

// TestPostgresPruneListsEachParentsLeavesOnce is the final-review fix:
// pruneLeaves re-listed its parent's leaf partitions (a catalog query) on
// every call, and Prune called it once per project for every per-project
// job — so an org with N projects re-ran the same catalog walk N times for
// each parent. Hoisted: each parent's leaves are listed once per Prune call
// and reused across every project.
//
// Behaviour is covered elsewhere (TestPostgresPrunePerProject,
// TestPostgresPruneOtherCategory, etc.) and must stay identical; this test
// is only about how many times the catalog is walked. It counts the exact
// statement leafPartitionsOf issues (the recursive pg_inherits walk) through
// the debug-bar recorder: with all nine pruneJobs cutoffs non-zero
// (domain.DefaultSelfHosted) and three projects, exactly nine catalog walks
// — one per partitioned parent — must happen, not nine times three.
func TestPostgresPruneListsEachParentsLeavesOnce(t *testing.T) {
	stores := newInstrumentedStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_1") // creates p_org_1

	for _, slug := range []string{"proj_b", "proj_c"} {
		if err := stores.Meta.CreateProject(sys, &domain.Project{
			ID: domain.ProjectID("p_" + slug), OrgID: "org_1", Slug: slug, Name: slug, CreatedAt: time.Now(),
		}); err != nil {
			t.Fatalf("CreateProject %s: %v", slug, err)
		}
	}
	// 3 projects total: p_org_1, p_proj_b, p_proj_c.

	now := time.Now().UTC()
	pol := domain.DefaultSelfHosted("org_1", now) // every *Days field > 0: no job is skipped

	rec := debugbar.NewRecorder(0)
	ctx := debugbar.WithRecorder(tenant.With(context.Background(), "org_1"), rec)
	if _, err := stores.Events.Prune(ctx, pol, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	qs := rec.Finish("prune", "internal", 0).Queries

	walks := 0
	for _, q := range qs {
		if strings.Contains(q.SQL, "WITH RECURSIVE tree") {
			walks++
		}
	}
	if walks != 9 {
		t.Fatalf("catalog walks = %d, want exactly 9 (one per partitioned parent, regardless of project count)", walks)
	}
}
