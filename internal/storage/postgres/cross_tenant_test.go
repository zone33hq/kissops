// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// Cross-tenant reads at the store layer, with the policies switched on.
//
// The HTTP probe in internal/app drives the real router and is the better test
// of the two, because it covers the wiring where forgotten scopes actually
// live. This one covers what that cannot reach: store methods no page happens
// to call today, and the exact shape of the attack — a caller who passes
// another tenant's id as an argument while holding a perfectly valid session of
// their own.
//
// Every case asks org B for something that belongs to org A, in a context bound
// to org B. Two independent things have to fail for a leak: the `org_id = ?`
// predicate in the query, and the row-level security policy underneath it.
// Running on newEnforcedStores rather than newStores is what makes the second
// one real — newStores connects as the table owner, which bypasses every
// policy it owns.

func TestCrossTenantReadsReturnNothing(t *testing.T) {
	stores, _ := newEnforcedStores(t)
	sys := tenant.AsSystem(context.Background())
	now := time.Now().UTC().Truncate(time.Second)

	const (
		orgA  = domain.OrgID("org_a")
		orgB  = domain.OrgID("org_b")
		projA = domain.ProjectID("p_org_a")
	)
	for _, o := range []domain.OrgID{orgA, orgB} {
		if err := stores.Meta.CreateOrg(sys, &domain.Org{
			ID: o, Name: string(o), Plan: "self_hosted", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrg %s: %v", o, err)
		}
	}

	ctxA := tenant.With(context.Background(), orgA)
	ctxB := tenant.With(context.Background(), orgB)
	seedTenantA(t, stores, ctxA, orgA, projA, now)

	// Every case runs as org B, naming org A's rows. "Nothing" means an empty
	// result or ErrNotFound; anything else is a leak.
	cases := []struct {
		name string
		run  func(ctx context.Context) (any, error)
	}{
		{"Meta.ListProjects", func(ctx context.Context) (any, error) {
			return stores.Meta.ListProjects(ctx, orgA)
		}},
		{"Meta.GetProject", func(ctx context.Context) (any, error) {
			return stores.Meta.GetProject(ctx, orgA, projA)
		}},
		{"Meta.ListIngestTokens", func(ctx context.Context) (any, error) {
			return stores.Meta.ListIngestTokens(ctx, orgA, projA)
		}},
		{"Meta.ListPingMonitors", func(ctx context.Context) (any, error) {
			return stores.Meta.ListPingMonitors(ctx, orgA)
		}},
		{"Meta.GetPingMonitor", func(ctx context.Context) (any, error) {
			return stores.Meta.GetPingMonitor(ctx, orgA, "pm_a")
		}},
		{"Meta.ListAlerts", func(ctx context.Context) (any, error) {
			return stores.Meta.ListAlerts(ctx, orgA, "", 0, 100)
		}},
		{"Meta.GetAlert", func(ctx context.Context) (any, error) {
			return stores.Meta.GetAlert(ctx, orgA, "al_a")
		}},
		{"Meta.ListOpenAlerts", func(ctx context.Context) (any, error) {
			return stores.Meta.ListOpenAlerts(ctx, orgA)
		}},
		{"Meta.GetMemberProjectScope", func(ctx context.Context) (any, error) {
			return stores.Meta.GetMemberProjectScope(ctx, orgA, "u_a")
		}},
		{"Events.GetErrorGroup", func(ctx context.Context) (any, error) {
			return stores.Events.GetErrorGroup(ctx, orgA, projA, "gk_a")
		}},
		{"Events.CountErrorsInWindow", func(ctx context.Context) (any, error) {
			return stores.Events.CountErrorsInWindow(ctx, orgA, projA,
				now.Add(-24*time.Hour), now.Add(24*time.Hour))
		}},
		{"Events.SearchLogs", func(ctx context.Context) (any, error) {
			return stores.Events.SearchLogs(ctx, domain.LogQuery{
				OrgID: orgA, ProjectID: projA,
				Since: now.Add(-24 * time.Hour), Until: now.Add(24 * time.Hour), Limit: 100,
			})
		}},
		{"Status.GetStatusPageByProject", func(ctx context.Context) (any, error) {
			return stores.Status.GetStatusPageByProject(ctx, orgA, projA)
		}},
		{"Status.ListComponents", func(ctx context.Context) (any, error) {
			return stores.Status.ListComponents(ctx, orgA, "sp_a")
		}},
		{"Backups.ListSchedules", func(ctx context.Context) (any, error) {
			return stores.Backups.ListSchedules(ctx, orgA, projA)
		}},
		{"Backups.ListLateBackups", func(ctx context.Context) (any, error) {
			return stores.Backups.ListLateBackups(ctx, orgA, now)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The control first: org A must actually be able to see its own
			// row. Without this an assertion of "org B saw nothing" passes for
			// a method that returns nothing to anybody, and the case is
			// worthless.
			got, err := tc.run(ctxA)
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("as the owning tenant: %v", err)
			}
			if isEmptyResult(got) {
				t.Fatalf("the owning tenant sees nothing either (err=%v) — this case "+
					"proves nothing about isolation; fix the seed or drop the case", err)
			}

			got, err = tc.run(ctxB)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return // correct: not found for the other tenant
				}
				t.Fatalf("unexpected error for the other tenant: %v", err)
			}
			if !isEmptyResult(got) {
				t.Errorf("org B read org A's data: %+v", got)
			}
		})
	}
}

// seedTenantA gives org A one row of every kind the cases above ask for.
func seedTenantA(t *testing.T, s *storage.Stores, ctx context.Context, org domain.OrgID, proj domain.ProjectID, now time.Time) {
	t.Helper()

	if err := s.Meta.CreateProject(ctx, &domain.Project{
		ID: proj, OrgID: org, Slug: "web", Name: "web", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := s.Meta.CreateIngestToken(ctx, &domain.IngestToken{
		ID: "tok_a", OrgID: org, ProjectID: proj, Token: "secret_a", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateIngestToken: %v", err)
	}
	if err := s.Meta.UpsertPingMonitor(ctx, &domain.PingMonitor{
		ID: "pm_a", OrgID: org, ProjectID: proj, Kind: "uptime", Name: "a monitor",
		URL: "https://a.example", CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertPingMonitor: %v", err)
	}
	if _, err := s.Meta.OpenAlert(ctx, &domain.Alert{
		ID: "al_a", OrgID: org, ProjectID: proj,
		Source: domain.AlertSourceTrigger, Severity: domain.SeverityError,
		Title: "a is on fire", DedupKey: "dk_a",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_default",
	}); err != nil {
		t.Fatalf("OpenAlert: %v", err)
	}

	ev := &domain.ErrorEvent{
		ID: "ee_a", OrgID: org, ProjectID: proj, GroupKey: "gk_a",
		Timestamp: now, Level: "error", Platform: "python",
		Message: "boom", ExcType: "ValueError", ExcValue: "boom",
		StackTrace: []domain.StackFrame{{Function: "f", Filename: "a.py", Lineno: 1}},
	}
	if err := s.Events.IngestError(ctx, ev); err != nil {
		t.Fatalf("IngestError: %v", err)
	}
	if err := s.Events.IngestLogs(ctx, []domain.LogEvent{{
		OrgID: org, ProjectID: proj, Category: "app", Timestamp: now,
		Level: "info", Source: "shop", Raw: []byte("a log line"),
	}}); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}

	if err := s.Status.CreateStatusPage(ctx, &domain.StatusPage{
		ID: "sp_a", OrgID: org, ProjectID: proj, Slug: "a-status", Name: "A Status",
		PublicEnabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}
	if err := s.Status.CreateComponent(ctx, &domain.StatusComponent{
		ID: "sc_a", OrgID: org, StatusPageID: "sp_a", Name: "API", Position: 1,
		StatusMode: domain.StatusModeManual, CurrentStatus: domain.StatusOperational,
		CurrentStatusSetAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateComponent: %v", err)
	}

	// A scoped member, so GetMemberProjectScope has something to return. The
	// role matters: SetMemberProjectScope refuses owners and admins outright,
	// since scoping the people who administer the org locks them out of it.
	if err := s.Meta.CreateUser(ctx, &domain.User{
		ID: "u_a", Email: "member@a.example", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := s.Meta.AddMembership(ctx, &domain.Membership{
		OrgID: org, UserID: "u_a", Role: domain.RoleResponder, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	if err := s.Meta.SetMemberProjectScope(ctx, org, "u_a", []domain.ProjectID{proj}); err != nil {
		t.Fatalf("SetMemberProjectScope: %v", err)
	}

	if err := s.Backups.UpsertSchedule(ctx, &domain.BackupSchedule{
		OrgID: org, ProjectID: proj, Source: "pg-main",
		ExpectedEvery: 24 * time.Hour, GraceWindow: time.Hour,
	}); err != nil {
		t.Fatalf("UpsertSchedule: %v", err)
	}
}

// isEmptyResult reports whether a store call returned nothing at all. Slices
// come back empty; single-row getters come back nil.
func isEmptyResult(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case int64:
		return x == 0
	case int:
		return x == 0
	case []domain.Project:
		return len(x) == 0
	case *domain.Project:
		return x == nil
	case []domain.IngestToken:
		return len(x) == 0
	case []domain.PingMonitor:
		return len(x) == 0
	case *domain.PingMonitor:
		return x == nil
	case []domain.Alert:
		return len(x) == 0
	case *domain.Alert:
		return x == nil
	case []domain.ProjectID:
		return len(x) == 0
	case *domain.ErrorGroup:
		return x == nil
	case []domain.LogEvent:
		return len(x) == 0
	case *domain.StatusPage:
		return x == nil
	case []domain.StatusComponent:
		return len(x) == 0
	case []domain.BackupSchedule:
		return len(x) == 0
	case []domain.LateBackup:
		return len(x) == 0
	}
	// An unrecognised type must not be silently treated as empty: that would
	// turn a leak into a pass. Fail loudly instead — add the case.
	panic("cross_tenant_test: unhandled result type; add it to isEmptyResult")
}

// TestMigration0039BackfillGivesExistingPagesAToken is the Postgres half of the
// backfill check (the SQLite half lives in sqlstore/status_test.go).
//
// The two engines cannot share this statement: randomness in SQL has no
// portable spelling, so the migration ships `randomblob` on one side and
// `gen_random_uuid()` on the other. Two expressions written once each and
// exercised by nothing is how a deploy discovers that one of them yields
// duplicates, or NULL, or the wrong width — on the install that already has
// status pages in it.
//
// The statement is read out of the shipped file rather than copied here, so
// the test cannot drift from what actually runs.
func TestMigration0039BackfillGivesExistingPagesAToken(t *testing.T) {
	stores, schema := newEnforcedStores(t)
	sys := tenant.AsSystem(context.Background())
	now := time.Now().UTC()

	for i, org := range []domain.OrgID{"o_a", "o_b"} {
		if err := stores.Meta.CreateOrg(sys, &domain.Org{
			ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrg: %v", err)
		}
		ctx := tenant.With(context.Background(), org)
		proj := domain.ProjectID("p_" + string(org))
		if err := stores.Meta.CreateProject(ctx, &domain.Project{
			ID: proj, OrgID: org, Slug: "site", Name: "Site", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject: %v", err)
		}
		if err := stores.Status.CreateStatusPage(ctx, &domain.StatusPage{
			ID: domain.StatusPageID(fmt.Sprintf("sp_%d", i)), OrgID: org, ProjectID: proj,
			Slug: "status", Name: "Status", PublicToken: fmt.Sprintf("%040d", i+1),
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateStatusPage: %v", err)
		}
	}

	// Reach past the stores to the privileged pool: this is surgery to make the
	// rows look pre-migration, not something the application may do.
	admin := adminConn(t, schema)
	defer admin.Close()
	if _, err := admin.Exec(`DROP INDEX idx_status_pages_public_token`); err != nil {
		t.Fatalf("drop index: %v", err)
	}
	if _, err := admin.Exec(`UPDATE status_pages SET public_token = ''`); err != nil {
		t.Fatalf("clear tokens: %v", err)
	}
	if _, err := admin.Exec(backfillStatementFrom(t, "migrations/0039_status_page_public_token.sql")); err != nil {
		t.Fatalf("run the shipped backfill: %v", err)
	}

	rows, err := admin.Query(`SELECT id, public_token FROM status_pages ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	var n int
	for rows.Next() {
		var id, token string
		if err := rows.Scan(&id, &token); err != nil {
			t.Fatal(err)
		}
		n++
		if len(token) != 2*domain.PublicTokenBytes {
			t.Errorf("%s: token %q is %d characters, want %d",
				id, token, len(token), 2*domain.PublicTokenBytes)
		}
		if strings.Trim(token, "0123456789abcdef") != "" {
			t.Errorf("%s: token %q is not lowercase hex", id, token)
		}
		if seen[token] {
			t.Errorf("%s: token %q was handed to more than one page — the expression "+
				"is not being evaluated per row", id, token)
		}
		seen[token] = true
	}
	if n != 2 {
		t.Fatalf("checked %d pages, want 2", n)
	}
}

// adminConn opens a privileged handle pinned to one test schema. search_path
// travels in the DSN rather than as a SET, because this is a pool and a SET
// would bind to whichever connection happened to run it.
func adminConn(t *testing.T, schema string) *sql.DB {
	t.Helper()
	base := testURL(t)
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	db, err := sql.Open("pgx", base+sep+"search_path="+schema)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	return db
}

// backfillStatementFrom pulls the UPDATE out of a migration file, so the test
// runs the SQL that actually ships rather than a copy that can drift from it.
func backfillStatementFrom(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	i := strings.Index(string(body), "UPDATE status_pages")
	if i < 0 {
		t.Fatalf("%s has no UPDATE statement — has the backfill been renamed?", path)
	}
	stmt := string(body)[i:]
	j := strings.Index(stmt, ";")
	if j < 0 {
		t.Fatalf("%s: unterminated UPDATE", path)
	}
	return stmt[:j+1]
}
