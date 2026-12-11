// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiterAllowsUpToLimitThenRefusesUntilWindowPasses(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if !l.Allow("k", now) {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if l.Allow("k", now) {
		t.Fatal("4th attempt allowed")
	}
	if !l.Allow("other", now) {
		t.Fatal("different key refused")
	}
	if !l.Allow("k", now.Add(time.Minute+time.Second)) {
		t.Fatal("refused after the window passed")
	}
}

// TestLimiterSweepsExpiredKeys pins the fix-round bound on unattended growth:
// on a public login door, an attacker who cycles through distinct emails or
// IPs must not grow the hits map forever. 50 keys hit once each, then one
// more Allow past the window must trigger a sweep that drops every key with
// no hits left in the window.
func TestLimiterSweepsExpiredKeys(t *testing.T) {
	l := NewLimiter(1000, time.Minute)
	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 50; i++ {
		key := fmt.Sprintf("k%d", i)
		if !l.Allow(key, now) {
			t.Fatalf("key %d refused unexpectedly", i)
		}
	}
	if !l.Allow("new-key", now.Add(time.Minute+time.Second)) {
		t.Fatal("new key refused unexpectedly")
	}
	if len(l.hits) != 1 {
		t.Fatalf("want 1 key remaining after sweep, got %d", len(l.hits))
	}
}

// TestLimiterPeekDoesNotRecord pins the split that lets a successful login
// go unbudgeted: Peek must report the same answer every time and never
// leave a hit behind, however many times it is called.
func TestLimiterPeekDoesNotRecord(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		if !l.Peek("k", now) {
			t.Fatalf("peek %d refused; Peek must never record a hit", i+1)
		}
	}
	if got := len(l.hits["k"]); got != 0 {
		t.Fatalf("Peek left %d hits recorded, want 0", got)
	}
}

// TestLimiterRecordCounts pins the other half: Record always appends,
// regardless of the limit, so RecordFailure reliably charges a failed
// login even back-to-back.
func TestLimiterRecordCounts(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	l.Record("k", now)
	l.Record("k", now)
	l.Record("k", now)
	if got := len(l.hits["k"]); got != 3 {
		t.Fatalf("hits recorded = %d, want 3", got)
	}
	if l.Peek("k", now) {
		t.Fatal("peek allowed a 4th attempt after 3 Records at the limit")
	}
}
