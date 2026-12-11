// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"testing"
	"time"
)

// TestTimeFmtIsLexicographicallyOrdered is the regression guard for the
// variable-width timestamp bug. Every ts range predicate in this package is a
// TEXT comparison, so the stored format has to sort the same way the instants
// do. RFC3339Nano trims trailing zeros, which broke that within any one second.
func TestTimeFmtIsLexicographicallyOrdered(t *testing.T) {
	base := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	instants := []time.Time{
		base,
		base.Add(1 * time.Nanosecond),
		base.Add(500 * time.Millisecond),
		base.Add(550 * time.Millisecond),
		base.Add(999999999 * time.Nanosecond),
		base.Add(time.Second),
	}
	prev := instants[0].UTC().Format(timeFmt)
	for _, in := range instants[1:] {
		cur := in.UTC().Format(timeFmt)
		if !(prev < cur) {
			t.Fatalf("string order disagrees with time order: %q (%v) is not < %q (%v)",
				prev, in.Add(-1), cur, in)
		}
		prev = cur
	}
}

// TestParseTimeReadsBothWidths pins the other half of the contract: rows
// written before the format change are variable-width, and must still parse.
func TestParseTimeReadsBothWidths(t *testing.T) {
	want := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	for _, s := range []string{
		"2026-09-09T12:00:00Z",           // legacy whole second
		"2026-09-09T12:00:00.000000000Z", // current fixed width
	} {
		got, err := parseTime(s)
		if err != nil {
			t.Fatalf("parseTime(%q): %v", s, err)
		}
		if !got.Equal(want) {
			t.Fatalf("parseTime(%q) = %v, want %v", s, got, want)
		}
	}
	if got, err := parseTime("2026-09-09T12:00:00.5Z"); err != nil {
		t.Fatalf("parseTime legacy fractional: %v", err)
	} else if !got.Equal(want.Add(500 * time.Millisecond)) {
		t.Fatalf("parseTime legacy fractional = %v", got)
	}
}
