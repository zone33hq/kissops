// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import "testing"

func TestBuildInfoDefaultsToDev(t *testing.T) {
	b := BuildInfo()
	if b.Version != "dev" || b.Commit != "dev" || b.BuildTime != "dev" {
		t.Fatalf("unlinked build should report dev everywhere, got %+v", b)
	}
}

func TestBuildInfoReadsLinkerValues(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "1.4.0"
	if got := BuildInfo().Version; got != "1.4.0" {
		t.Fatalf("BuildInfo().Version = %q, want 1.4.0", got)
	}
}
