// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func mkRow(org domain.OrgID, route string, hour time.Time, n, sum, max int64, bucket int) domain.RouteTimingRow {
	r := domain.RouteTimingRow{
		OrgID: org, Route: route, HourBucket: hour,
		SampleCount: n, SumMS: sum, MaxMS: max,
	}
	r.Buckets[bucket] = n
	return r
}

func TestRouteTimingsUpsertIsAdditive(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	hour := time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC)

	// Two independent app instances flushing the same (org, route, hour).
	if err := s.UpsertRouteTimings(ctx, []domain.RouteTimingRow{
		mkRow("org_1", "GET /errors", hour, 10, 100, 40, 2),
	}); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if err := s.UpsertRouteTimings(ctx, []domain.RouteTimingRow{
		mkRow("org_1", "GET /errors", hour, 5, 25, 90, 2),
	}); err != nil {
		t.Fatalf("second upsert: %v", err)
	}

	rows, err := s.ListRouteTimings(ctx, "org_1", hour.Add(-time.Hour), hour.Add(time.Hour))
	if err != nil {
		t.Fatalf("ListRouteTimings: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	if rows[0].SampleCount != 15 {
		t.Errorf("SampleCount = %d, want 15 (additive)", rows[0].SampleCount)
	}
	if rows[0].SumMS != 125 {
		t.Errorf("SumMS = %d, want 125", rows[0].SumMS)
	}
	if rows[0].MaxMS != 90 {
		t.Errorf("MaxMS = %d, want 90 (max of both)", rows[0].MaxMS)
	}
	if rows[0].Buckets[2] != 15 {
		t.Errorf("Buckets[2] = %d, want 15", rows[0].Buckets[2])
	}
}

func TestRouteTimingsScopedToOrg(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	hour := time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC)

	if err := s.UpsertRouteTimings(ctx, []domain.RouteTimingRow{
		mkRow("org_1", "GET /errors", hour, 1, 5, 5, 0),
		mkRow("org_2", "GET /errors", hour, 7, 70, 12, 1),
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	rows, err := s.ListRouteTimings(ctx, "org_1", hour.Add(-time.Hour), hour.Add(time.Hour))
	if err != nil {
		t.Fatalf("ListRouteTimings: %v", err)
	}
	if len(rows) != 1 || rows[0].SampleCount != 1 {
		t.Fatalf("org_1 saw %+v, want only its own single row", rows)
	}
}

// TestListRouteTimingsIncludesCurrentHourBucket guards the exact regression
// found in the final whole-branch review: hour_bucket is TEXT floored to the
// top of the hour (hourBucketFmt), so calling ListRouteTimings with
// until = time.Now() (as usage.go does on every page load) formats "until" as
// the *current*, still-filling bucket. An exclusive upper bound would compare
// that bucket against itself and always lose — the newest hour of data,
// exactly the data a "last 24h" dashboard most wants to show, silently never
// appears until an hour later. This reproduces it directly: 7 samples land in
// the bucket for "now" and 3 in the previous hour; querying with until = now
// (not rounded up) must return both.
func TestListRouteTimingsIncludesCurrentHourBucket(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	currentHour := now.Truncate(time.Hour)
	previousHour := currentHour.Add(-time.Hour)

	if err := s.UpsertRouteTimings(ctx, []domain.RouteTimingRow{
		mkRow("org_1", "GET /errors", currentHour, 7, 70, 30, 1),
		mkRow("org_1", "GET /errors", previousHour, 3, 30, 10, 0),
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	// until is "now" (mid-hour, unrounded) exactly like usage.go's Show — not
	// rounded up to the next hour boundary.
	rows, err := s.ListRouteTimings(ctx, "org_1", now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatalf("ListRouteTimings: %v", err)
	}

	var total int64
	for _, r := range rows {
		total += r.SampleCount
	}
	if total != 10 {
		t.Fatalf("ListRouteTimings returned %d rows totalling %d samples, want 10 (7 current-hour + 3 previous-hour)", len(rows), total)
	}
}

func TestPruneRouteTimings(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC)

	if err := s.UpsertRouteTimings(ctx, []domain.RouteTimingRow{
		mkRow("org_1", "GET /errors", old, 1, 1, 1, 0),
		mkRow("org_1", "GET /errors", recent, 1, 1, 1, 0),
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	n, err := s.PruneRouteTimings(ctx, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("PruneRouteTimings: %v", err)
	}
	if n != 1 {
		t.Errorf("pruned %d, want 1", n)
	}
	rows, _ := s.ListRouteTimings(ctx, "org_1", old.Add(-time.Hour), recent.Add(time.Hour))
	if len(rows) != 1 {
		t.Errorf("got %d rows after prune, want 1", len(rows))
	}
}
