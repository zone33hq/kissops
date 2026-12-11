// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "testing"

func TestSurfaceForTable(t *testing.T) {
	if got := SurfaceForTable("transaction_events"); got != "Endpoints" {
		t.Errorf("transaction_events → %q, want Endpoints", got)
	}
	if got := SurfaceForTable("no_such_table"); got != "" {
		t.Errorf("unknown table → %q, want empty", got)
	}
}

func TestSurfaceTablesAreUnique(t *testing.T) {
	seen := map[string]string{}
	for _, s := range Surfaces {
		for _, tbl := range s.Tables {
			if prev, dup := seen[tbl]; dup {
				t.Errorf("table %q claimed by both %q and %q", tbl, prev, s.Name)
			}
			seen[tbl] = s.Name
		}
	}
}
