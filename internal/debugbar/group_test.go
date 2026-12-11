// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"testing"
	"time"
)

func TestGroupCollapsesIdenticalStatements(t *testing.T) {
	var qs []Query
	for i := 0; i < 20; i++ {
		qs = append(qs, Query{
			SQL: "SELECT * FROM projects WHERE id = ?", Norm: "SELECT * FROM projects WHERE id = ?",
			Dur: time.Millisecond, Rows: 1, Caller: "project_store.go:88",
		})
	}
	got := Group(qs)
	if len(got) != 1 {
		t.Fatalf("got %d groups, want 1", len(got))
	}
	if got[0].Count != 20 {
		t.Errorf("Count = %d, want 20", got[0].Count)
	}
	if got[0].Total != 20*time.Millisecond {
		t.Errorf("Total = %v, want 20ms", got[0].Total)
	}
	if got[0].Rows != 20 {
		t.Errorf("Rows = %d, want 20", got[0].Rows)
	}
	if !got[0].NPlus1 {
		t.Errorf("NPlus1 = false, want true for a 20× repeat")
	}
	if len(got[0].Callers) != 1 || got[0].Callers[0] != "project_store.go:88" {
		t.Errorf("Callers = %v, want [project_store.go:88]", got[0].Callers)
	}
}

func TestGroupBelowThresholdIsNotFlagged(t *testing.T) {
	qs := []Query{
		{Norm: "SELECT 1", Dur: time.Millisecond},
		{Norm: "SELECT 1", Dur: time.Millisecond},
	}
	got := Group(qs)
	if len(got) != 1 {
		t.Fatalf("got %d groups, want 1", len(got))
	}
	if got[0].NPlus1 {
		t.Errorf("NPlus1 = true for a 2× repeat, want false (threshold is %d)", NPlus1Threshold)
	}
}

// TestGroupSortsByTotalTime is the point of the whole feature: 140 × 5 ms is
// the bug, and a single well-behaved 600 ms query must not outrank it. Sorting
// by per-query duration would bury exactly the finding this tool exists for.
func TestGroupSortsByTotalTime(t *testing.T) {
	var qs []Query
	qs = append(qs, Query{Norm: "SLOW ONE", Dur: 600 * time.Millisecond})
	for i := 0; i < 140; i++ {
		qs = append(qs, Query{Norm: "N PLUS ONE", Dur: 5 * time.Millisecond})
	}
	got := Group(qs)
	if len(got) != 2 {
		t.Fatalf("got %d groups, want 2", len(got))
	}
	if got[0].Norm != "N PLUS ONE" {
		t.Errorf("first group = %q, want %q (700ms total beats a single 600ms query)", got[0].Norm, "N PLUS ONE")
	}
}

func TestGroupDeduplicatesCallers(t *testing.T) {
	qs := []Query{
		{Norm: "SELECT 1", Caller: "a.go:1"},
		{Norm: "SELECT 1", Caller: "a.go:1"},
		{Norm: "SELECT 1", Caller: "b.go:2"},
		{Norm: "SELECT 1", Caller: ""},
	}
	got := Group(qs)
	if len(got[0].Callers) != 2 {
		t.Errorf("Callers = %v, want 2 distinct non-empty entries", got[0].Callers)
	}
}

func TestGroupEmptyInput(t *testing.T) {
	if got := Group(nil); len(got) != 0 {
		t.Errorf("Group(nil) = %v, want empty", got)
	}
}
