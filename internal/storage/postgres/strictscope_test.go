// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/storage/postgres"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// Strict mode turns the quiet half of fail-closed into a loud one.
//
// In production, a tenant-path query that forgets its scope returns zero rows.
// That is the right default there — a silent empty result is far better than a
// cross-tenant read, and it is what keeps one forgotten scope from taking the
// instance down. In a test suite it is the wrong default entirely: the bug
// looks exactly like "there is no data", which is how the public status page
// shipped broken on Postgres and stayed that way.
//
// With KISSOPS_RLS_STRICT=1 the driver refuses the statement instead, so every
// test that touches Postgres becomes a tenant-scope test for free.

// TestStrictScopeRefusesAnUnscopedTenantStatement is the point of the feature.
func TestStrictScopeRefusesAnUnscopedTenantStatement(t *testing.T) {
	stores, _ := newStores(t)

	prev := postgres.StrictScope.Load()
	postgres.StrictScope.Store(true)
	t.Cleanup(func() { postgres.StrictScope.Store(prev) })

	// No org, and not marked AsSystem: the "someone forgot" path.
	_, err := stores.Meta.ListProjects(context.Background(), "org_a")
	if err == nil {
		t.Fatal("an unscoped tenant query succeeded under strict mode; " +
			"it should have been refused rather than quietly returning nothing")
	}
	if !strings.Contains(err.Error(), "tenant scope") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

// TestStrictScopeAllowsSystemStatements is the other half, and the one that
// decides whether this feature is usable at all.
//
// Pre-auth lookups genuinely have no tenant — resolving a session cookie is
// what tells you which org the caller belongs to, so it cannot be scoped by
// one. Those run on the privileged pool via Sys(). If strict mode fired on them
// too it would break login, ingest and the public status page on every install
// that switched it on, and the flag would simply never be used.
func TestStrictScopeAllowsSystemStatements(t *testing.T) {
	stores, _ := newStores(t)

	prev := postgres.StrictScope.Load()
	postgres.StrictScope.Store(true)
	t.Cleanup(func() { postgres.StrictScope.Store(prev) })

	// Explicitly marked unscoped: instance-wide, legitimate.
	if _, err := stores.Meta.ListOrgIDs(tenant.AsSystem(context.Background())); err != nil {
		t.Fatalf("AsSystem statement refused under strict mode: %v", err)
	}

	// And the shape that has no AsSystem marker at all, because it arrives on
	// an ordinary anonymous request context: a session-cookie lookup. This runs
	// on the admin pool through Sys(), where strict mode must stay out of the
	// way.
	if _, err := stores.Meta.LookupSession(context.Background(), "no-such-token"); err == nil {
		t.Fatal("LookupSession returned no error for an unknown token")
	} else if strings.Contains(err.Error(), "tenant scope") {
		t.Errorf("strict mode refused a pre-auth lookup on the privileged pool: %v", err)
	}
}

// TestStrictScopeOffByDefault pins the production semantics. Turning a silent
// empty result into a hard error on a live instance would convert one
// forgotten scope into an outage, so the default has to stay quiet.
func TestStrictScopeOffByDefault(t *testing.T) {
	if os.Getenv("KISSOPS_RLS_STRICT") != "" {
		t.Skip("KISSOPS_RLS_STRICT is set for this run, which is what CI does; " +
			"the default is what this asserts")
	}
	stores, _ := newStores(t)

	if postgres.StrictScope.Load() {
		t.Fatal("strict mode is on without KISSOPS_RLS_STRICT being set")
	}
	if _, err := stores.Meta.ListProjects(context.Background(), "org_a"); err != nil {
		t.Fatalf("unscoped query errored with strict mode off: %v", err)
	}
}
