// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"sync"
	"testing"
)

func push(r *Ring, path string) *Capture {
	c := &Capture{Path: path}
	r.Push(c)
	return c
}

func TestRingAssignsUniqueIDs(t *testing.T) {
	r := NewRing(4)
	a, b := push(r, "/a"), push(r, "/b")
	if a.ID == "" || b.ID == "" {
		t.Fatalf("Push left an empty ID: %q, %q", a.ID, b.ID)
	}
	if a.ID == b.ID {
		t.Errorf("ids collide: both %q", a.ID)
	}
}

func TestRingListIsNewestFirst(t *testing.T) {
	r := NewRing(4)
	push(r, "/a")
	push(r, "/b")
	push(r, "/c")

	got := r.List()
	want := []string{"/c", "/b", "/a"}
	if len(got) != len(want) {
		t.Fatalf("got %d captures, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Path != want[i] {
			t.Errorf("List()[%d].Path = %q, want %q", i, got[i].Path, want[i])
		}
	}
}

func TestRingEvictsOldest(t *testing.T) {
	r := NewRing(3)
	first := push(r, "/a")
	push(r, "/b")
	push(r, "/c")
	push(r, "/d") // evicts /a

	got := r.List()
	if len(got) != 3 {
		t.Fatalf("got %d captures, want 3 (ring size)", len(got))
	}
	if got[0].Path != "/d" || got[2].Path != "/b" {
		t.Errorf("after eviction List() = %q…%q, want /d…/b", got[0].Path, got[2].Path)
	}
	if r.Get(first.ID) != nil {
		t.Errorf("Get(%q) returned an evicted capture", first.ID)
	}
}

func TestRingGetAndLatest(t *testing.T) {
	r := NewRing(4)
	if r.Latest() != nil {
		t.Errorf("Latest() on empty ring = %v, want nil", r.Latest())
	}
	a := push(r, "/a")
	b := push(r, "/b")

	if got := r.Get(a.ID); got != a {
		t.Errorf("Get(%q) = %v, want the /a capture", a.ID, got)
	}
	if got := r.Get("nope"); got != nil {
		t.Errorf("Get(unknown) = %v, want nil", got)
	}
	if got := r.Latest(); got != b {
		t.Errorf("Latest() = %v, want the /b capture", got)
	}
}

func TestRingConcurrentPush(t *testing.T) {
	r := NewRing(64)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				r.Push(&Capture{Path: "/x"})
			}
		}()
	}
	wg.Wait()
	if got := len(r.List()); got != 64 {
		t.Errorf("List() returned %d, want 64 (ring is full)", got)
	}
}
