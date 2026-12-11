// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package firehose

import (
	"testing"
	"time"
)

func TestRingWraparound(t *testing.T) {
	b := NewBuffers(5)
	base := time.Now()
	for i := 0; i < 7; i++ {
		b.Push("p1", Event{Timestamp: base.Add(time.Duration(i) * time.Millisecond), Category: "app", Outcome: "routed", Raw: []byte("L")})
	}
	out, _ := b.Since("p1", base.Add(-time.Hour))
	if len(out) != 5 {
		t.Fatalf("len=%d want 5 (capacity)", len(out))
	}
	// chronological order, oldest first
	for i := 1; i < len(out); i++ {
		if out[i].Timestamp.Before(out[i-1].Timestamp) {
			t.Fatalf("not chronological")
		}
	}
}

func TestTenantIsolation(t *testing.T) {
	b := NewBuffers(10)
	base := time.Now()
	b.Push("p1", Event{Timestamp: base, Category: "app", Outcome: "routed", Raw: []byte("a")})
	b.Push("p2", Event{Timestamp: base, Category: "app", Outcome: "routed", Raw: []byte("b")})
	out, _ := b.Since("p1", base.Add(-time.Hour))
	if len(out) != 1 || string(out[0].Raw) != "a" {
		t.Fatalf("cross-tenant leak: %+v", out)
	}
}

func TestSinceFilter(t *testing.T) {
	b := NewBuffers(10)
	base := time.Now()
	b.Push("p1", Event{Timestamp: base.Add(-2 * time.Second), Category: "app", Outcome: "routed", Raw: []byte("old")})
	b.Push("p1", Event{Timestamp: base, Category: "app", Outcome: "routed", Raw: []byte("new")})
	out, _ := b.Since("p1", base.Add(-1*time.Second))
	if len(out) != 1 || string(out[0].Raw) != "new" {
		t.Fatalf("since filter wrong: %+v", out)
	}
}

// Seq counts arrivals from 1, per project. It is the tail's cursor, so it
// has to be dense and monotonic within a project and independent across
// projects.
func TestSeqIsPerProjectAndMonotonic(t *testing.T) {
	b := NewBuffers(10)
	now := time.Now()
	for i := 0; i < 3; i++ {
		b.Push("p1", Event{Timestamp: now, Raw: []byte("a")})
	}
	b.Push("p2", Event{Timestamp: now, Raw: []byte("b")})

	out, cursor := b.SinceSeq("p1", 0)
	if len(out) != 3 {
		t.Fatalf("len=%d want 3", len(out))
	}
	for i, e := range out {
		if want := uint64(i + 1); e.Seq != want {
			t.Errorf("out[%d].Seq = %d, want %d", i, e.Seq, want)
		}
	}
	if cursor != 3 {
		t.Errorf("cursor = %d, want 3", cursor)
	}

	// p2 numbers from 1 of its own, untouched by p1's three pushes.
	out2, cursor2 := b.SinceSeq("p2", 0)
	if len(out2) != 1 || out2[0].Seq != 1 || cursor2 != 1 {
		t.Fatalf("p2 seq not independent: events=%+v cursor=%d", out2, cursor2)
	}
}

// The regression that matters: polling with the cursor returned by the last
// read yields nothing, instead of the same rows over and over.
func TestSinceSeqReturnsEachEventOnce(t *testing.T) {
	b := NewBuffers(10)
	now := time.Now()
	b.Push("p1", Event{Timestamp: now, Raw: []byte("one")})
	b.Push("p1", Event{Timestamp: now, Raw: []byte("two")})

	first, cursor := b.SinceSeq("p1", 0)
	if len(first) != 2 {
		t.Fatalf("first poll len=%d want 2", len(first))
	}
	second, cursor2 := b.SinceSeq("p1", cursor)
	if len(second) != 0 {
		t.Fatalf("second poll re-delivered %d events: %+v", len(second), second)
	}
	if cursor2 != cursor {
		t.Errorf("cursor moved with no new events: %d -> %d", cursor, cursor2)
	}

	b.Push("p1", Event{Timestamp: now, Raw: []byte("three")})
	third, _ := b.SinceSeq("p1", cursor2)
	if len(third) != 1 || string(third[0].Raw) != "three" {
		t.Fatalf("third poll = %+v, want only \"three\"", third)
	}
}

// Why the cursor is an arrival number and not a timestamp: logs come from
// many containers whose clocks disagree, so an event can arrive carrying a
// timestamp older than one already delivered. A Timestamp cursor drops it
// silently; a Seq cursor still delivers it.
func TestSinceSeqDeliversOutOfOrderTimestamps(t *testing.T) {
	b := NewBuffers(10)
	now := time.Now()
	b.Push("p1", Event{Timestamp: now, Raw: []byte("recent")})
	_, cursor := b.SinceSeq("p1", 0)

	// Arrives later, but claims to have happened a minute earlier.
	b.Push("p1", Event{Timestamp: now.Add(-time.Minute), Raw: []byte("laggard")})

	out, _ := b.SinceSeq("p1", cursor)
	if len(out) != 1 || string(out[0].Raw) != "laggard" {
		t.Fatalf("late arrival dropped: %+v", out)
	}
}

// An unknown project must leave the cursor where it is. Resetting it to 0
// would make the next poll replay the whole ring.
func TestSinceSeqUnknownProjectKeepsCursor(t *testing.T) {
	b := NewBuffers(10)
	out, cursor := b.SinceSeq("nope", 42)
	if len(out) != 0 {
		t.Fatalf("events=%+v want none", out)
	}
	if cursor != 42 {
		t.Errorf("cursor = %d, want it unchanged at 42", cursor)
	}
}
