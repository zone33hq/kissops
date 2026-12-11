// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"strings"
	"testing"
	"time"
)

func TestIsBaselining(t *testing.T) {
	now := time.Date(2026, 5, 17, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		createdAt time.Time
		want      bool
	}{
		{"created 1h ago is baselining", now.Add(-1 * time.Hour), true},
		{"created 6d ago is baselining", now.Add(-6 * 24 * time.Hour), true},
		{"created exactly 7d ago is NOT baselining (boundary)", now.Add(-7 * 24 * time.Hour), false},
		{"created 30d ago is not baselining", now.Add(-30 * 24 * time.Hour), false},
		{"future created date (clock skew) is baselining — fail-safe", now.Add(1 * time.Hour), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsBaselining(tc.createdAt, now); got != tc.want {
				t.Fatalf("IsBaselining(%v, %v) = %v, want %v", tc.createdAt, now, got, tc.want)
			}
		})
	}
}

func TestBaselineProgress(t *testing.T) {
	now := time.Date(2026, 5, 17, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		createdAt time.Time
		want      string
	}{
		// Sub-hour ages clamp to "1h" so the UI shows motion from minute one.
		{"30min old shows 1h / 7d", now.Add(-30 * time.Minute), "1h / 7d"},
		{"12h old shows 12h / 7d", now.Add(-12 * time.Hour), "12h / 7d"},
		{"23h old shows 23h / 7d", now.Add(-23 * time.Hour), "23h / 7d"},
		{"24h old shows 1d / 7d", now.Add(-24 * time.Hour), "1d / 7d"},
		{"3d old shows 3d / 7d", now.Add(-3 * 24 * time.Hour), "3d / 7d"},
		{"future created date clamps to 1h / 7d", now.Add(1 * time.Hour), "1h / 7d"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BaselineProgress(tc.createdAt, now)
			if got != tc.want {
				t.Fatalf("BaselineProgress = %q, want %q", got, tc.want)
			}
			// Defensive: never emit "0h" or "0d" — those read as "broken" in the UI.
			if strings.Contains(got, "0h") || strings.Contains(got, "0d") {
				t.Fatalf("BaselineProgress emitted zero-magnitude string %q (UX bug — should clamp to ≥1)", got)
			}
		})
	}
}
