// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// DefaultRouteCap bounds distinct (org, route) keys held in memory. Routes come
// from ServeMux patterns, so the real cardinality is the route table times the
// org count; the cap is a backstop against a bug turning raw paths into keys.
const DefaultRouteCap = 200

type routeKey struct {
	org   domain.OrgID
	route string
}

type routeAgg struct {
	sampleCount int64
	sumMS       int64
	maxMS       int64
	buckets     [domain.LatencyBucketCount]int64
}

// RouteTimer accumulates per-(org, route) latency in memory between flushes.
// Safe for concurrent use.
type RouteTimer struct {
	mu      sync.Mutex
	m       map[routeKey]*routeAgg
	cap     int
	dropped int64
}

// NewRouteTimer returns a timer holding at most capacity distinct keys.
// capacity <= 0 means DefaultRouteCap.
func NewRouteTimer(capacity int) *RouteTimer {
	if capacity <= 0 {
		capacity = DefaultRouteCap
	}
	return &RouteTimer{m: map[routeKey]*routeAgg{}, cap: capacity}
}

// Observe records one request. Unknown routes past the cap are counted as
// dropped rather than growing the map without bound.
func (t *RouteTimer) Observe(org domain.OrgID, route string, ms int64) {
	if route == "" {
		return
	}
	if ms < 0 {
		ms = 0
	}
	k := routeKey{org: org, route: route}

	t.mu.Lock()
	defer t.mu.Unlock()

	a, ok := t.m[k]
	if !ok {
		if len(t.m) >= t.cap {
			t.dropped++
			return
		}
		a = &routeAgg{}
		t.m[k] = a
	}
	a.sampleCount++
	a.sumMS += ms
	if ms > a.maxMS {
		a.maxMS = ms
	}
	a.buckets[domain.BucketFor(ms)]++
}

// Drain removes and returns everything accumulated so far, stamped with hour.
// The timer is empty afterwards; on a failed write the caller must hand the
// rows back via Merge rather than retrying the same INSERT (the SQL upsert is
// additive, so a naive retry would double-count).
func (t *RouteTimer) Drain(hour time.Time) []domain.RouteTimingRow {
	t.mu.Lock()
	defer t.mu.Unlock()

	rows := make([]domain.RouteTimingRow, 0, len(t.m))
	for k, a := range t.m {
		rows = append(rows, domain.RouteTimingRow{
			OrgID:       k.org,
			Route:       k.route,
			HourBucket:  hour,
			SampleCount: a.sampleCount,
			SumMS:       a.sumMS,
			MaxMS:       a.maxMS,
			Buckets:     a.buckets,
		})
	}
	t.m = map[routeKey]*routeAgg{}
	return rows
}

// Merge folds rows back into the live timer. Used to restore a drained batch
// after a failed flush. Ignores the cap: these keys were already admitted.
func (t *RouteTimer) Merge(rows []domain.RouteTimingRow) {
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, r := range rows {
		k := routeKey{org: r.OrgID, route: r.Route}
		a, ok := t.m[k]
		if !ok {
			a = &routeAgg{}
			t.m[k] = a
		}
		a.sampleCount += r.SampleCount
		a.sumMS += r.SumMS
		if r.MaxMS > a.maxMS {
			a.maxMS = r.MaxMS
		}
		for i := 0; i < domain.LatencyBucketCount; i++ {
			a.buckets[i] += r.Buckets[i]
		}
	}
}

// Dropped returns the cumulative count of observations rejected by the cap.
func (t *RouteTimer) Dropped() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped
}
