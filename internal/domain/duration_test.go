// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"testing"
	"time"
)

func TestHumanDur(t *testing.T) {
	cases := map[time.Duration]string{
		45 * time.Second: "45s",
		5 * time.Minute:  "5m",
		time.Hour:        "1h",
		90 * time.Minute: "1h30m",
		24 * time.Hour:   "1d",
		30 * time.Hour:   "1d6h",
		168 * time.Hour:  "7d",
		0:                "0s",
	}
	for d, want := range cases {
		if got := HumanDur(d); got != want {
			t.Errorf("HumanDur(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestHumanAgo(t *testing.T) {
	cases := map[time.Duration]string{
		2 * time.Second:    "just now",
		3 * time.Minute:    "3m ago",
		2 * time.Hour:      "2h ago",
		5 * 24 * time.Hour: "5d ago",
	}
	for d, want := range cases {
		if got := HumanAgo(d); got != want {
			t.Errorf("HumanAgo(%v) = %q, want %q", d, got, want)
		}
	}
}
