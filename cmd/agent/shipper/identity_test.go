// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package shipper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveID_OverrideWinsAndLeavesFileAlone(t *testing.T) {
	dir := t.TempDir()

	// No file yet: the override is used and no file is created.
	missing := filepath.Join(dir, "sub", "agent_id")
	id, err := ResolveID("  web-role  ", missing)
	if err != nil || id != "web-role" {
		t.Fatalf("ResolveID = %q, %v", id, err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("override wrote the id file: stat err = %v", err)
	}

	// Existing file: the override still wins and the file is unchanged.
	existing := filepath.Join(dir, "agent_id")
	if err := os.WriteFile(existing, []byte("persisted-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if id, err := ResolveID("web-role", existing); err != nil || id != "web-role" {
		t.Fatalf("ResolveID with file = %q, %v", id, err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "persisted-id\n" {
		t.Fatalf("id file changed to %q", b)
	}

	// No override: the persisted id.
	if id, err := ResolveID("", existing); err != nil || id != "persisted-id" {
		t.Fatalf("ResolveID without override = %q, %v", id, err)
	}
}
