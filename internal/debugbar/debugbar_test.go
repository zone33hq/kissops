// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRecorderAddNormalizesAndCountsRows(t *testing.T) {
	r := NewRecorder(0)
	r.Add(Query{SQL: "SELECT  1  FROM t", Dur: 5 * time.Millisecond, Rows: 3})

	c := r.Finish("GET", "/x", 200)
	if len(c.Queries) != 1 {
		t.Fatalf("got %d queries, want 1", len(c.Queries))
	}
	if c.Queries[0].Norm != "SELECT 1 FROM t" {
		t.Errorf("Norm = %q, want %q", c.Queries[0].Norm, "SELECT 1 FROM t")
	}
	if c.Queries[0].Rows != 3 {
		t.Errorf("Rows = %d, want 3", c.Queries[0].Rows)
	}
}

// TestRecorderCapEnforced pins the §5.2 bound: a runaway loop must not turn a
// diagnostic tool into the outage. Overflow is counted, not appended.
func TestRecorderCapEnforced(t *testing.T) {
	r := NewRecorder(3)
	for i := 0; i < 10; i++ {
		r.Add(Query{SQL: "SELECT 1"})
	}
	c := r.Finish("GET", "/x", 200)
	if len(c.Queries) != 3 {
		t.Errorf("kept %d queries, want 3", len(c.Queries))
	}
	if c.Dropped != 7 {
		t.Errorf("Dropped = %d, want 7", c.Dropped)
	}
}

func TestRecorderSetRouteLastWriteWins(t *testing.T) {
	r := NewRecorder(0)
	r.SetRoute("GET /")
	r.SetRoute("GET /logs")
	if got := r.Finish("GET", "/logs", 200).Route; got != "GET /logs" {
		t.Errorf("Route = %q, want %q", got, "GET /logs")
	}
}

// TestRecorderSetRouteIgnoresEmpty: an unmatched request produces an empty
// pattern from mux.Handler, and that must not clobber a pattern an inner
// TagRoute already set.
func TestRecorderSetRouteIgnoresEmpty(t *testing.T) {
	r := NewRecorder(0)
	r.SetRoute("GET /logs")
	r.SetRoute("")
	if got := r.Finish("GET", "/logs", 200).Route; got != "GET /logs" {
		t.Errorf("Route = %q, want %q", got, "GET /logs")
	}
}

// TestNilRecorderIsNoOp is the whole safety story: worker and migration code
// paths carry no recorder, and the instrumented driver calls these methods
// unconditionally.
func TestNilRecorderIsNoOp(t *testing.T) {
	var r *Recorder
	r.Add(Query{SQL: "SELECT 1"})
	r.SetRoute("GET /")
	// Reaching here without a panic is the assertion.
}

func TestRecorderFromContext(t *testing.T) {
	if got := RecorderFrom(context.Background()); got != nil {
		t.Errorf("RecorderFrom(empty) = %v, want nil", got)
	}
	r := NewRecorder(0)
	if got := RecorderFrom(WithRecorder(context.Background(), r)); got != r {
		t.Errorf("RecorderFrom round-trip returned %v, want %v", got, r)
	}
}

func TestRecorderConcurrentAdd(t *testing.T) {
	r := NewRecorder(1000)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				r.Add(Query{SQL: "SELECT 1"})
				r.SetRoute("GET /x")
			}
		}()
	}
	wg.Wait()
	if got := len(r.Finish("GET", "/x", 200).Queries); got != 500 {
		t.Errorf("got %d queries, want 500", got)
	}
}
