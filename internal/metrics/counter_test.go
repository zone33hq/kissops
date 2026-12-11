// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"testing"
	"time"
)

func TestCounterInc(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	c := newCounterAt(base)
	c.IncAt(base)
	c.IncAt(base)
	c.IncAt(base.Add(7 * time.Second))  // advances 1 bucket (5s buckets)
	c.IncAt(base.Add(13 * time.Second)) // advances 1 more
	snap := c.SnapshotAt(base.Add(13 * time.Second))
	if snap[59] != 1 {
		t.Fatalf("head should have 1 got %d", snap[59])
	}
	if snap[58] != 1 {
		t.Fatalf("bucket-1 should have 1 got %d", snap[58])
	}
	if snap[57] != 2 {
		t.Fatalf("oldest non-zero should have 2 got %d", snap[57])
	}
}

func TestCounterDecaysWhenIdle(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	c := newCounterAt(base)
	c.IncAt(base)
	// skip 70 buckets ahead (350s) — everything should be zero
	later := base.Add(350 * time.Second)
	snap := c.SnapshotAt(later)
	for i, v := range snap {
		if v != 0 {
			t.Fatalf("bucket %d should be 0 got %d", i, v)
		}
	}
}
