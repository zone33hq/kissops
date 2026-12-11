// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestRouteTimerObserveAndDrain(t *testing.T) {
	rt := NewRouteTimer(10)
	rt.Observe("org_1", "GET /errors", 3)
	rt.Observe("org_1", "GET /errors", 7)
	rt.Observe("org_1", "GET /errors", 9000)

	hour := time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC)
	rows := rt.Drain(hour)
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	r := rows[0]
	if r.SampleCount != 3 {
		t.Errorf("SampleCount = %d, want 3", r.SampleCount)
	}
	if r.SumMS != 9010 {
		t.Errorf("SumMS = %d, want 9010", r.SumMS)
	}
	if r.MaxMS != 9000 {
		t.Errorf("MaxMS = %d, want 9000", r.MaxMS)
	}
	if r.Buckets[0] != 1 || r.Buckets[1] != 1 || r.Buckets[domain.LatencyBucketCount-1] != 1 {
		t.Errorf("buckets = %v, want one each in 0, 1, overflow", r.Buckets)
	}
	if !r.HourBucket.Equal(hour) {
		t.Errorf("HourBucket = %v, want %v", r.HourBucket, hour)
	}

	// Drain must empty the timer.
	if again := rt.Drain(hour); len(again) != 0 {
		t.Errorf("second Drain returned %d rows, want 0", len(again))
	}
}

func TestRouteTimerCapDrops(t *testing.T) {
	rt := NewRouteTimer(2)
	rt.Observe("org_1", "GET /a", 1)
	rt.Observe("org_1", "GET /b", 1)
	rt.Observe("org_1", "GET /c", 1) // over cap
	rt.Observe("org_1", "GET /a", 1) // existing key still accepted

	if got := rt.Dropped(); got != 1 {
		t.Errorf("Dropped = %d, want 1", got)
	}
	rows := rt.Drain(time.Now().UTC().Truncate(time.Hour))
	if len(rows) != 2 {
		t.Errorf("got %d rows, want 2", len(rows))
	}
}

func TestRouteTimerMergeIsAdditive(t *testing.T) {
	rt := NewRouteTimer(10)
	hour := time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC)
	rt.Observe("org_1", "GET /errors", 3)

	var back domain.RouteTimingRow
	back.OrgID = "org_1"
	back.Route = "GET /errors"
	back.HourBucket = hour
	back.SampleCount = 5
	back.SumMS = 50
	back.MaxMS = 40
	back.Buckets[3] = 5
	rt.Merge([]domain.RouteTimingRow{back})

	rows := rt.Drain(hour)
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	if rows[0].SampleCount != 6 {
		t.Errorf("SampleCount = %d, want 6", rows[0].SampleCount)
	}
	if rows[0].SumMS != 53 {
		t.Errorf("SumMS = %d, want 53", rows[0].SumMS)
	}
	if rows[0].MaxMS != 40 {
		t.Errorf("MaxMS = %d, want 40", rows[0].MaxMS)
	}
}

func TestRouteTimerConcurrent(t *testing.T) {
	rt := NewRouteTimer(50)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				rt.Observe("org_1", "GET /errors", 4)
			}
		}()
	}
	wg.Wait()
	rows := rt.Drain(time.Now().UTC().Truncate(time.Hour))
	if len(rows) != 1 || rows[0].SampleCount != 5000 {
		t.Errorf("SampleCount = %v, want 5000", rows)
	}
}
