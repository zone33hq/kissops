// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestMigration0055BackfillPingsDaysFourteenToSeven is the Postgres half of
// the 0055 backfill check (the SQLite half lives in
// sqlstore/migration_0055_test.go).
//
// Unlike 0039's token backfill, this statement has no randomness and no
// dialect-specific expression, so both migration files are byte-identical —
// but it still runs here rather than being trusted to "obviously also work",
// because retention_policies is the one table every Postgres org row gets
// through CreateOrg, and a WHERE clause that quietly matched too much (or too
// little) on this engine is exactly the kind of thing that only shows up
// once an install has non-default rows in it.
func TestMigration0055BackfillPingsDaysFourteenToSeven(t *testing.T) {
	stores, schema := newStores(t)
	ctx := context.Background()
	now := time.Now().UTC()

	for _, org := range []domain.OrgID{"org_old_default", "org_chose_30", "org_chose_3"} {
		if err := stores.Meta.CreateOrg(ctx, &domain.Org{
			ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrg %s: %v", org, err)
		}
	}

	// Reach past the stores to seed retention_policies rows as if they
	// predated the migration — CreateOrg itself does not create one.
	admin := adminConn(t, schema)
	defer admin.Close()
	seed := func(org domain.OrgID, pingsDays int) {
		t.Helper()
		if _, err := admin.Exec(
			`INSERT INTO retention_policies(
				org_id, errors_days, metrics_days, pings_days,
				hot_log_days, cold_log_days, updated_at
			 ) VALUES ($1, 14, 14, $2, 14, 0, '2026-01-01T00:00:00Z')`,
			string(org), pingsDays); err != nil {
			t.Fatalf("seed retention_policies %s: %v", org, err)
		}
	}
	seed("org_old_default", 14) // never touched the field -> must move to 7
	seed("org_chose_30", 30)    // deliberately longer -> must survive untouched
	seed("org_chose_3", 3)      // deliberately shorter -> must survive untouched

	if _, err := admin.Exec(updateStatementFrom(t, "migrations/0055_pings_days_default_7.sql", "UPDATE retention_policies")); err != nil {
		t.Fatalf("run the shipped backfill: %v", err)
	}

	for _, tc := range []struct {
		org  domain.OrgID
		want int
	}{
		{"org_old_default", 7},
		{"org_chose_30", 30},
		{"org_chose_3", 3},
	} {
		var got int
		if err := admin.QueryRow(`SELECT pings_days FROM retention_policies WHERE org_id = $1`, string(tc.org)).Scan(&got); err != nil {
			t.Fatalf("%s: scan: %v", tc.org, err)
		}
		if got != tc.want {
			t.Errorf("%s: pings_days = %d, want %d", tc.org, got, tc.want)
		}
	}
}

// updateStatementFrom pulls one UPDATE statement out of a migration file, so
// the test runs the SQL that actually ships rather than a copy that can drift
// from it. Generalises cross_tenant_test.go's backfillStatementFrom (which is
// hardcoded to "UPDATE status_pages") by taking the marker as a parameter.
func updateStatementFrom(t *testing.T, path, marker string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	i := strings.Index(string(body), marker)
	if i < 0 {
		t.Fatalf("%s has no %q — has the statement been renamed?", path, marker)
	}
	stmt := string(body)[i:]
	j := strings.Index(stmt, ";")
	if j < 0 {
		t.Fatalf("%s: unterminated statement", path)
	}
	return stmt[:j+1]
}
