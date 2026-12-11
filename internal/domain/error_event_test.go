// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"testing"
	"time"
)

func TestClassifyRegression(t *testing.T) {
	now := time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)
	quiet := 48 * time.Hour
	zero := time.Time{}

	cases := []struct {
		name         string
		group        ErrorGroup
		priorEventAt time.Time
		want         GroupRegression
	}{
		{
			name:  "fresh group fired today is NEW",
			group: ErrorGroup{FirstSeen: now.Add(-3 * time.Hour), LastSeen: now.Add(-1 * time.Hour)},
			want:  RegressionNew,
		},
		{
			name:  "group first_seen exactly 7d ago is still NEW (boundary)",
			group: ErrorGroup{FirstSeen: now.Add(-7*24*time.Hour + 1*time.Minute), LastSeen: now},
			want:  RegressionNew,
		},
		{
			name:  "old continuously-firing group is NOT resurfaced (no silent gap)",
			group: ErrorGroup{FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour)},
			// prior firing was right before the cutoff — there's no real quiet period.
			priorEventAt: now.Add(-quiet - 5*time.Minute),
			want:         RegressionNone,
		},
		{
			name:  "old group, quiet for a week, just fired = RESURFACED",
			group: ErrorGroup{FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour)},
			// last prior firing was 10 days ago → gap of (now-48h) - (now-10d) = ~8d ≥ 48h
			priorEventAt: now.Add(-10 * 24 * time.Hour),
			want:         RegressionResurfaced,
		},
		{
			name:  "old group with NO prior events older than cutoff (retention pruned) — not classified",
			group: ErrorGroup{FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour)},
			// zero time — caller observed no events older than the cutoff.
			priorEventAt: zero,
			want:         RegressionNone,
		},
		{
			name:  "old group whose last_seen is itself > 48h ago is NOT resurfaced (it's quiet now too)",
			group: ErrorGroup{FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-72 * time.Hour)},
			// last_seen 72h ago > 48h → fails the "recent firing" gate.
			priorEventAt: now.Add(-10 * 24 * time.Hour),
			want:         RegressionNone,
		},
		{
			name:  "NEW wins over RESURFACED when both would apply",
			group: ErrorGroup{FirstSeen: now.Add(-3 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour)},
			// Even if there were a "prior event 30d ago" (impossible for a 3d-old
			// group, but tests order-independence), NEW is the right label.
			priorEventAt: now.Add(-30 * 24 * time.Hour),
			want:         RegressionNew,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyRegression(tc.group, now, quiet, tc.priorEventAt)
			if got != tc.want {
				t.Fatalf("ClassifyRegression = %q, want %q", got, tc.want)
			}
		})
	}
}
