// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// The Postgres twin of sqlstore's TestEveryTableHasARetentionClass: every
// table in the schema, day partitions excepted (they are their parent's).
func TestEveryTableHasARetentionClass(t *testing.T) {
	stores, schema := newStores(t)
	rows, err := stores.DB.Sys().QueryContext(tenant.AsSystem(context.Background()), `
		SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND NOT c.relispartition`, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		n++
		if _, ok := domain.RetentionForTable(name); !ok {
			t.Errorf("table %q has no entry in domain.RetentionCatalog", name)
		}
	}
	if n == 0 {
		t.Fatal("no tables listed: the schema filter is wrong")
	}
}
