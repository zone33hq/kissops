// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"testing"
	"time"
)

func TestArchiveHealth_Stalled(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	cases := []struct {
		name string
		h    ArchiveHealth
		want bool
	}{
		{"healthy", ArchiveHealth{LastSuccessAt: at(10 * time.Minute), BehindSince: at(2 * time.Hour)}, false},
		{"failing but recent success", ArchiveHealth{ConsecutiveFailures: 5, LastSuccessAt: at(time.Hour)}, false},
		{"failing, no success for 6h", ArchiveHealth{ConsecutiveFailures: 3, LastSuccessAt: at(7 * time.Hour)}, true},
		{"failing, never succeeded", ArchiveHealth{ConsecutiveFailures: 3}, true},
		{"no errors but 6h behind (worker dead)", ArchiveHealth{BehindSince: at(6 * time.Hour)}, true},
		{"catching up is not stalled", ArchiveHealth{BehindSince: at(4 * time.Hour)}, false},
	}
	for _, c := range cases {
		if got := c.h.Stalled(now); got != c.want {
			t.Fatalf("%s: Stalled = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestArchiveHealth_StallCause(t *testing.T) {
	if got := (ArchiveHealth{LastError: "403 AccessDenied"}).StallCause(); got != "403 AccessDenied" {
		t.Fatalf("got %q", got)
	}
	if got := (ArchiveHealth{}).StallCause(); got == "" {
		t.Fatal("a stall with no recorded error must still name a cause")
	}
}
