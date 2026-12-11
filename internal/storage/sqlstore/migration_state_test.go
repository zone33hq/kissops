// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
)

func TestMigrationStateReportsNoGapOnAFreshDB(t *testing.T) {
	db := openTestDB(t)
	st, err := db.MigrationState(context.Background())
	if err != nil {
		t.Fatalf("MigrationState: %v", err)
	}
	if len(st.Embedded) == 0 {
		t.Fatal("no embedded migrations found")
	}
	if len(st.Missing) != 0 {
		t.Fatalf("fresh database reports gaps: %v", st.Missing)
	}
}

func TestMigrationStateFindsAGap(t *testing.T) {
	db := openTestDB(t)
	// Delete one applied row to simulate the runner-gap bug this rule exists for.
	if _, err := db.Raw().ExecContext(context.Background(),
		db.Dialect().Rebind("DELETE FROM schema_migrations WHERE version = ?"), 20); err != nil {
		t.Fatalf("seed gap: %v", err)
	}
	st, err := db.MigrationState(context.Background())
	if err != nil {
		t.Fatalf("MigrationState: %v", err)
	}
	if len(st.Missing) != 1 || st.Missing[0] != 20 {
		t.Fatalf("Missing = %v, want [20]", st.Missing)
	}
}
