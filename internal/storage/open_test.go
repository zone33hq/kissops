// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package storage

import (
	"context"
	"path/filepath"
	"testing"
)

// TestSQLiteStoresHaveAnExplainer guards against openSQLite losing the
// Explainer wiring: the debug bar's EXPLAIN button discovers it through
// Stores.Explainer, not by type-asserting Profilers.
func TestSQLiteStoresHaveAnExplainer(t *testing.T) {
	s, err := Open(context.Background(), Config{Backend: BackendSQLite, SQLitePath: filepath.Join(t.TempDir(), "k.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Explainer == nil {
		t.Fatal("SQLite stores lost their explainer")
	}
}
