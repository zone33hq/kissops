// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zone33hq/kissops/internal/storage/postgres"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

func TestExplainerPlansAPlaceholderQuery(t *testing.T) {
	stores, _ := newStores(t)
	seedOrg(t, tenant.AsSystem(context.Background()), stores, "org_a")
	if stores.Explainer == nil {
		t.Fatal("Postgres stores have no Explainer")
	}
	ctx := tenant.With(context.Background(), "org_a")
	// Captured statements carry $n placeholders and no values (spec D5).
	plan, err := stores.Explainer.ExplainQueryPlan(ctx,
		`SELECT id, name FROM projects WHERE org_id = $1 ORDER BY name`)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	if len(plan) == 0 || !strings.Contains(strings.Join(plan, "\n"), "projects") {
		t.Fatalf("plan: %q", plan)
	}
}

func TestExplainerRefusesWritesAndStacks(t *testing.T) {
	stores, _ := newStores(t)
	ctx := tenant.With(context.Background(), "org_a")
	for _, q := range []string{
		`INSERT INTO projects (id) VALUES ('x')`,
		`SELECT 1; DELETE FROM projects`,
	} {
		if _, err := stores.Explainer.ExplainQueryPlan(ctx, q); err == nil {
			t.Errorf("explain accepted %q", q)
		}
	}
}

// TestExplainerNeverExecutes: a data-modifying CTE passes the guard (it starts
// with WITH) but EXPLAIN without ANALYZE inside a read-only transaction must
// leave the table untouched.
func TestExplainerNeverExecutes(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")
	ctx := tenant.With(context.Background(), "org_a")
	before, _ := stores.Meta.ListProjects(ctx, "org_a")
	_, _ = stores.Explainer.ExplainQueryPlan(ctx,
		`WITH gone AS (DELETE FROM projects RETURNING id) SELECT count(*) FROM gone`)
	after, _ := stores.Meta.ListProjects(ctx, "org_a")
	if len(after) != len(before) || len(before) == 0 {
		t.Fatalf("explain executed a DELETE: before %d projects, after %d", len(before), len(after))
	}
}

// TestExplainerPlanShowsTheRLSFilter: on the enforced stores (a NOBYPASSRLS
// login role), the plan for a tenant table includes the policy predicate —
// the plan the user's own statement gets (spec D6).
func TestExplainerPlanShowsTheRLSFilter(t *testing.T) {
	stores, _ := newEnforcedStores(t)
	ctx := tenant.With(context.Background(), "org_a")
	plan, err := stores.Explainer.ExplainQueryPlan(ctx, `SELECT id FROM projects WHERE name = $1`)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	// kissops_current_org() may be inlined by the planner into its body,
	// current_setting('app.org_id'); either spelling proves the policy applied.
	if joined := strings.Join(plan, "\n"); !strings.Contains(joined, "kissops_current_org") && !strings.Contains(joined, "app.org_id") {
		t.Fatalf("RLS predicate missing from the plan:\n%s", strings.Join(plan, "\n"))
	}
}

func TestExplainPrefixNeverAnalyzes(t *testing.T) {
	if strings.Contains(strings.ToUpper(postgres.ExplainPrefixForTest), "ANALYZE") {
		t.Fatalf("explain prefix must never ANALYZE: %q", postgres.ExplainPrefixForTest)
	}
}

// TestExplainErrorHintsAtPostgres16 covers the GENERIC_PLAN wrapping without
// a database: no pre-16 server is available to reproduce the real error
// against, so this pins the matching logic directly.
func TestExplainErrorHintsAtPostgres16(t *testing.T) {
	const hint = "needs PostgreSQL 16 or newer (GENERIC_PLAN)"

	cases := []struct {
		name   string
		err    error
		hinted bool
	}{
		{
			name:   "unrelated error",
			err:    errors.New("connection reset by peer"),
			hinted: false,
		},
		{
			name:   "plain error mentioning generic_plan",
			err:    errors.New(`unrecognized EXPLAIN option "generic_plan"`),
			hinted: true,
		},
		{
			name: "PgError 42601 syntax_error naming generic_plan",
			err: &pgconn.PgError{
				Code:    "42601",
				Message: `unrecognized EXPLAIN option "generic_plan"`,
			},
			hinted: true,
		},
		{
			name: "PgError 22023 invalid_parameter_value naming generic_plan",
			err: &pgconn.PgError{
				Code:    "22023",
				Message: `EXPLAIN option GENERIC_PLAN requires PostgreSQL 16 or later`,
			},
			hinted: true,
		},
		{
			name: "PgError with an unrelated code and message",
			err: &pgconn.PgError{
				Code:    "42601",
				Message: `syntax error at or near "SLECT"`,
			},
			hinted: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := postgres.ExplainErrorForTest(c.err)
			if got == nil {
				t.Fatalf("explainError(%v) = nil", c.err)
			}
			if !errors.Is(got, c.err) && !strings.Contains(got.Error(), c.err.Error()) {
				t.Fatalf("explainError(%v) = %v, want it to wrap the original error", c.err, got)
			}
			if contains := strings.Contains(got.Error(), hint); contains != c.hinted {
				t.Fatalf("explainError(%v) = %q, want hint=%v", c.err, got.Error(), c.hinted)
			}
		})
	}
}

func TestExplainErrorNilIsNil(t *testing.T) {
	if got := postgres.ExplainErrorForTest(nil); got != nil {
		t.Fatalf("explainError(nil) = %v, want nil", got)
	}
}
