// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A clean checkout has no ./data: Open must create the parent directory of
// the default database path rather than fail with "unable to open database
// file".
func TestOpen_CreatesMissingParentDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data", "nested")
	path := filepath.Join(dir, "kissops.db")
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	defer db.Close()
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("parent directory not created: %v", err)
	}
	if perm := st.Mode().Perm(); perm&0o007 != 0 {
		t.Fatalf("parent directory mode %o: other users must get no access", perm)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("database file not created: %v", err)
	}
}
