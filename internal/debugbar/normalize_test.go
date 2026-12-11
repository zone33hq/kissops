// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"collapses whitespace", "SELECT  1\n  FROM   t", "SELECT 1 FROM t"},
		{"trims trailing semicolon", "SELECT 1 FROM t;", "SELECT 1 FROM t"},
		{"collapses IN list", "SELECT * FROM t WHERE id IN (?, ?, ?)", "SELECT * FROM t WHERE id IN (…)"},
		{"collapses single-element IN list", "SELECT * FROM t WHERE id IN (?)", "SELECT * FROM t WHERE id IN (…)"},
		{"IN list is case insensitive", "SELECT * FROM t WHERE id in (?,?)", "SELECT * FROM t WHERE id IN (…)"},
		{"leaves plain placeholders alone", "SELECT * FROM t WHERE a = ? AND b = ?", "SELECT * FROM t WHERE a = ? AND b = ?"},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("%s: Normalize(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// TestNormalizeIdempotent matters because Recorder.Add normalizes on the way
// in and the grouping pass in Task 3 keys on the result. If a second pass
// changed the string, two executions of the same statement could land in
// different groups and the N+1 detector would silently under-report.
func TestNormalizeIdempotent(t *testing.T) {
	for _, in := range []string{
		"SELECT * FROM t WHERE id IN (?, ?, ?);",
		"SELECT  1  FROM t",
	} {
		once := Normalize(in)
		if twice := Normalize(once); twice != once {
			t.Errorf("Normalize not idempotent for %q: %q then %q", in, once, twice)
		}
	}
}
