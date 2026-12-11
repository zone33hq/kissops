// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
)

// TestMigration0055_PingsDaysFourteenToSeven exercises 0055: lowering the raw
// ping_events retention default from 14 to 7 now that ping_rollup_daily
// carries the 90-day SLA figure. The
// migration must only touch rows still sitting at the OLD default (14) —
// an org that deliberately chose a different value (30, or a shorter 3) must
// keep it.
//
// Same approach as migration_0025_test.go: open a fresh in-memory DB (which
// already applies every migration, 0055 included), seed rows as if they
// predated it, then re-exec 0055's own statement in isolation so the test
// exercises exactly the SQL that ships.
func TestMigration0055_PingsDaysFourteenToSeven(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	seed := func(org string, pingsDays int) {
		t.Helper()
		if _, err := d.SQL().ExecContext(ctx,
			`INSERT INTO orgs(id, name, plan, created_at) VALUES (?, ?, 'self_hosted', '2026-01-01T00:00:00Z')`,
			org, org); err != nil {
			t.Fatalf("seed org %s: %v", org, err)
		}
		if _, err := d.SQL().ExecContext(ctx,
			`INSERT INTO retention_policies(
				org_id, errors_days, metrics_days, pings_days,
				hot_log_days, cold_log_days, updated_at
			 ) VALUES (?, 14, 14, ?, 14, 0, '2026-01-01T00:00:00Z')`,
			org, pingsDays); err != nil {
			t.Fatalf("seed retention_policies %s: %v", org, err)
		}
	}

	seed("org_old_default", 14) // never touched the field -> must move to 7
	seed("org_chose_30", 30)    // deliberately longer -> must survive untouched
	seed("org_chose_3", 3)      // deliberately shorter -> must survive untouched

	body, err := migrationsFS.ReadFile("migrations/0055_pings_days_default_7.sql")
	if err != nil {
		t.Fatalf("read migration 0055: %v", err)
	}
	if _, err := d.SQL().ExecContext(ctx, string(body)); err != nil {
		t.Fatalf("re-exec 0055: %v", err)
	}

	for _, tc := range []struct {
		org  string
		want int
	}{
		{"org_old_default", 7},
		{"org_chose_30", 30},
		{"org_chose_3", 3},
	} {
		var got int
		row := d.SQL().QueryRowContext(ctx, `SELECT pings_days FROM retention_policies WHERE org_id = ?`, tc.org)
		if err := row.Scan(&got); err != nil {
			t.Fatalf("%s: scan: %v", tc.org, err)
		}
		if got != tc.want {
			t.Errorf("%s: pings_days = %d, want %d", tc.org, got, tc.want)
		}
	}
}
