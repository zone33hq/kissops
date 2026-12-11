// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package retention

import (
	"reflect"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestCeilings_MaxAcrossOrgsZeroWins covers the R7 mapping end to end: two
// orgs, one of which holds AccessLogDays forever (0). The max wins for every
// field neither org zeroed; zero wins outright for logs_access (that org
// said "never drop" for it) and for logs_other, which must outlive every
// named log category including the one an org held forever.
func TestCeilings_MaxAcrossOrgsZeroWins(t *testing.T) {
	pols := []domain.RetentionPolicy{
		{ErrorsDays: 14, MetricsDays: 10, PingsDays: 5, AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 14, TransactionsRawDays: 2},
		{ErrorsDays: 14, MetricsDays: 20, PingsDays: 15, AppLogDays: 30, AccessLogDays: 0, AuditLogDays: 20, TransactionsRawDays: 9},
	}
	got := Ceilings(pols)
	want := map[string]int{
		"error_events":       14,
		"transaction_events": 9,
		"system_metrics":     20,
		"hardware_checks":    20,
		"ping_events":        15,
		"logs_app":           30,
		"logs_access":        0,
		"logs_audit":         20,
		"logs_other":         0,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Ceilings = %+v, want %+v", got, want)
	}
}

// TestCeilings_NoPoliciesIsEmptyMap pins the "drop nothing" default: an empty
// map, not a map of nines all zeroed, so a future caller can't mistake it
// for "every parent explicitly held."
func TestCeilings_NoPoliciesIsEmptyMap(t *testing.T) {
	got := Ceilings(nil)
	if len(got) != 0 {
		t.Fatalf("Ceilings(nil) = %+v, want empty map", got)
	}
}

// TestCeilings_LogsOtherSurvivesWhenNoCategoryIsZero is the positive
// complement of the zero-wins case above: with no org holding any of the
// three named categories forever, logs_other is the max over orgs of that
// org's own max(App,Access,Audit) — not simply the max of all nine numbers,
// and not pinned to any single category.
func TestCeilings_LogsOtherSurvivesWhenNoCategoryIsZero(t *testing.T) {
	pols := []domain.RetentionPolicy{
		{AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 14},
		{AppLogDays: 5, AccessLogDays: 40, AuditLogDays: 6},
	}
	got := Ceilings(pols)
	if got["logs_other"] != 40 {
		t.Fatalf("logs_other = %d, want 40 (max over orgs of max(App,Access,Audit))", got["logs_other"])
	}
}

// TestHolds_EarliestWins covers the common case: each org contributes
// whichever categories its own archive guard reported, and the result keeps
// the strictest (earliest) floor per category — the slowest org's archive
// gates the day, not the fastest.
func TestHolds_EarliestWins(t *testing.T) {
	base := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	later := base.Add(10 * 24 * time.Hour)
	earlier := base.Add(-10 * 24 * time.Hour)
	floors := []map[string]time.Time{
		{"app": later, "access": base},
		{"app": earlier},
	}
	got := Holds(floors)
	if !got["app"].Equal(earlier) {
		t.Fatalf("app hold = %v, want %v (earliest wins)", got["app"], earlier)
	}
	if !got["access"].Equal(base) {
		t.Fatalf("access hold = %v, want %v", got["access"], base)
	}
	if _, ok := got["audit"]; ok {
		t.Fatalf("audit should be absent: no org reported it, got %v", got["audit"])
	}
}

// TestHolds_HoldAllWins proves the "any HoldAll wins" rule falls out of
// earliest-wins for free: domain.HoldAll is defined as earlier than any
// stored row, so it is never beaten by a later, real floor.
func TestHolds_HoldAllWins(t *testing.T) {
	later := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	floors := []map[string]time.Time{
		{"audit": later},
		{"audit": domain.HoldAll},
	}
	got := Holds(floors)
	if !got["audit"].Equal(domain.HoldAll) {
		t.Fatalf("audit hold = %v, want HoldAll", got["audit"])
	}
}

// TestHolds_NoFloorsIsEmptyMap pins the "no guard, no floors" default: an
// empty map, which DropExpiredPartitions reads as "no category held."
func TestHolds_NoFloorsIsEmptyMap(t *testing.T) {
	got := Holds(nil)
	if len(got) != 0 {
		t.Fatalf("Holds(nil) = %+v, want empty map", got)
	}
}
