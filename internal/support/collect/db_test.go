// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// newCollectTestDB opens an in-memory sqlstore DB with migrations applied.
func newCollectTestDB(t *testing.T) *sqlstore.DB {
	t.Helper()
	db, err := sqlstore.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("sqlstore.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestDBCollectorsAreSkippedInDegradedMode(t *testing.T) {
	// A box whose app failed to start still produces a bundle.
	files, failures := Gather(context.Background(), testDeps()) // Deps.DB is nil
	if _, ok := files["version.json"]; !ok {
		t.Fatal("degraded mode must still produce the process files")
	}
	for _, f := range failures {
		if f.Collector == "migrations.json" {
			t.Fatal("a nil DB is an expected state, not a collector failure")
		}
	}
}

func TestCollectStorageRunsIntegrityCheckByDefault(t *testing.T) {
	d := testDeps()
	d.DB = newCollectTestDB(t)
	d.Dialect = "sqlite"

	body, err := collectStorage(context.Background(), d)
	if err != nil {
		t.Fatalf("collectStorage: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if _, ok := got["integrity_check"]; !ok {
		t.Fatalf("storage.json = %v, want integrity_check — a downloaded bundle must still run the pragma", got)
	}
	if _, ok := got["integrity_check_skipped"]; ok {
		t.Fatalf("storage.json = %v, want no integrity_check_skipped when SkipIntegrityCheck is false", got)
	}
}

// TestCollectStorageSkipsIntegrityCheckForTheLivePage pins Finding 1 of the
// final whole-branch review: PRAGMA integrity_check is a full-database scan,
// and SQLite runs on a single connection, so every view of the live Instance
// page would otherwise block ingest and every other page for as long as the
// scan takes. SkipIntegrityCheck lets the live page opt out while a
// downloaded bundle still runs it (see the test above).
func TestCollectStorageSkipsIntegrityCheckForTheLivePage(t *testing.T) {
	d := testDeps()
	d.DB = newCollectTestDB(t)
	d.Dialect = "sqlite"
	d.SkipIntegrityCheck = true

	body, err := collectStorage(context.Background(), d)
	if err != nil {
		t.Fatalf("collectStorage: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if _, ok := got["integrity_check"]; ok {
		t.Fatalf("storage.json = %v, want no integrity_check — the pragma must not have run", got)
	}
	if skipped, ok := got["integrity_check_skipped"]; !ok || skipped != true {
		t.Fatalf("storage.json = %v, want integrity_check_skipped: true", got)
	}
}

func TestMigrationsCollectorReportsTheGap(t *testing.T) {
	d := testDeps()
	d.DB = newCollectTestDB(t) // opens an in-memory sqlstore DB with migrations applied

	body, err := collectMigrations(context.Background(), d)
	if err != nil {
		t.Fatalf("collectMigrations: %v", err)
	}
	var got struct {
		Embedded []int `json:"embedded"`
		Missing  []int `json:"missing"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(got.Embedded) == 0 {
		t.Fatal("no embedded migrations reported")
	}
	if len(got.Missing) != 0 {
		t.Fatalf("fresh DB reports gaps: %v", got.Missing)
	}
}
