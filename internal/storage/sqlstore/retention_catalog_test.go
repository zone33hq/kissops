// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// Every SQLite table must be in domain.RetentionCatalog, so /usage can say how
// long its rows live. A new migration that adds a table fails here until the
// table is classified. internal/storage/postgres has the Postgres twin.
func TestEveryTableHasARetentionClass(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	rows, err := db.Raw().QueryContext(context.Background(),
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if _, ok := domain.RetentionForTable(name); !ok {
			t.Errorf("table %q has no entry in domain.RetentionCatalog", name)
		}
	}
}
