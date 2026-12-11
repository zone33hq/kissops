// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import "testing"

// TestParseLeaf is the pure parser test for parseLeaf, which both the
// partition dropper and Prune use: Prune calls it to skip leaves wholly newer
// than a retention cutoff without querying them.
func TestParseLeaf(t *testing.T) {
	known := []string{"logs_app", "logs_access", "error_events", "transaction_events"}
	for _, tc := range []struct {
		name, parent string
		day          string
		ok           bool
	}{
		{"logs_app_20261001", "logs_app", "2026-10-01", true},
		{"logs_access_20260930", "logs_access", "2026-09-30", true},
		{"error_events_20261231", "error_events", "2026-12-31", true},
		{"logs_app_default", "", "", false},
		{"logs_app_2026101", "", "", false},
		{"logs_app_20261301", "", "", false}, // month 13
		{"unknown_20261001", "", "", false},
		{"logs_app_20261001_x", "", "", false},
	} {
		parent, day, ok := parseLeaf(tc.name, known)
		if ok != tc.ok || (ok && (parent != tc.parent || day.Format("2006-01-02") != tc.day)) {
			t.Errorf("parseLeaf(%q) = %q, %v, %v", tc.name, parent, day, ok)
		}
	}
}
