// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/debugbar"
	"github.com/zone33hq/kissops/internal/storage"
	"github.com/zone33hq/kissops/internal/storage/postgres"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// newInstrumentedStores is newStores with the debug bar's recording driver on.
func newInstrumentedStores(t *testing.T) *storage.Stores {
	t.Helper()
	t.Setenv("KISSOPS_TEST_PG_INSTRUMENT", "1")
	stores, _ := newStores(t)
	return stores
}

// TestInstrumentedPostgresCapturesStatements: with the flag on, a store call
// lands in the request's recorder with its rows counted, its caller named and
// no bind values.
func TestInstrumentedPostgresCapturesStatements(t *testing.T) {
	stores := newInstrumentedStores(t)
	seedOrg(t, tenant.AsSystem(context.Background()), stores, "org_a")

	rec := debugbar.NewRecorder(0)
	ctx := debugbar.WithRecorder(tenant.With(context.Background(), "org_a"), rec)
	projects, err := stores.Meta.ListProjects(ctx, "org_a")
	if err != nil {
		t.Fatal(err)
	}
	qs := rec.Finish("GET", "/projects", 200).Queries
	var found *debugbar.Query
	for i := range qs {
		if strings.Contains(qs[i].SQL, "projects") {
			found = &qs[i]
		}
	}
	if found == nil {
		t.Fatalf("ListProjects not captured; got %+v", qs)
	}
	if found.Rows != len(projects) || found.Caller == "" || strings.Contains(found.SQL, "org_a") {
		t.Fatalf("capture: rows=%d (want %d) caller=%q sql=%q", found.Rows, len(projects), found.Caller, found.SQL)
	}
	for _, q := range qs {
		if strings.Contains(q.SQL, "set_config") {
			t.Fatalf("the RLS scope statement must not be captured (spec D1): %q", q.SQL)
		}
	}
}

// TestInstrumentedTenantPoolKeepsStrictScope: the recorder sits outside the
// RLS driver, so strict mode must still refuse an unscoped tenant statement.
func TestInstrumentedTenantPoolKeepsStrictScope(t *testing.T) {
	stores := newInstrumentedStores(t)
	prev := postgres.StrictScope.Load()
	postgres.StrictScope.Store(true)
	t.Cleanup(func() { postgres.StrictScope.Store(prev) })
	if _, err := stores.Meta.ListProjects(context.Background(), "org_a"); err == nil ||
		!strings.Contains(err.Error(), "tenant scope") {
		t.Fatalf("unscoped statement through the recorder was not refused: %v", err)
	}
}

// TestRecorderAndRLSConnAgreeOnNamedValueChecker pins that neither wrapper
// implements driver.NamedValueChecker, so database/sql's default argument
// conversion applies on both paths identically. Adding it to one wrapper must
// force a look at the other.
func TestRecorderAndRLSConnAgreeOnNamedValueChecker(t *testing.T) {
	plain, instrumented := postgres.ConnTypesForTest()
	_, a := plain.(driver.NamedValueChecker)
	_, b := instrumented.(driver.NamedValueChecker)
	if a != b {
		t.Fatalf("NamedValueChecker: rls conn %v, recording conn %v — they must agree", a, b)
	}
}
