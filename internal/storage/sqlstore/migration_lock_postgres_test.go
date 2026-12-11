// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/zone33hq/kissops/internal/storage/postgres"
)

// TestConcurrentBootsMigrateOnce: two replicas starting together against an
// empty schema both run ApplyMigrations. Without the advisory lock both
// execute the same DDL and one fails ("relation already exists", or a
// duplicate schema_migrations row); with it the second waits, finds every
// version applied, and does nothing.
func TestConcurrentBootsMigrateOnce(t *testing.T) {
	base := os.Getenv("KISSOPS_TEST_PG_URL")
	if base == "" {
		t.Skip("set KISSOPS_TEST_PG_URL (or run `make test-pg`) to exercise concurrent Postgres migrations")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("miglock_%d", time.Now().UnixNano())

	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(ctx, `DROP SCHEMA `+schema+` CASCADE`) })

	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	url := base + sep + "search_path=" + schema

	const replicas = 3
	var wg sync.WaitGroup
	errs := make([]error, replicas)
	for i := range replicas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			db, err := postgres.Open(ctx, url, "", false, false)
			if err == nil {
				err = db.Close()
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("replica %d: %v", i, err)
		}
	}

	var rows, distinct int
	if err := admin.QueryRowContext(ctx,
		`SELECT count(*), count(DISTINCT version) FROM `+schema+`.schema_migrations`).Scan(&rows, &distinct); err != nil {
		t.Fatal(err)
	}
	if rows != distinct {
		t.Errorf("schema_migrations has %d rows for %d versions: a migration ran twice", rows, distinct)
	}
}
