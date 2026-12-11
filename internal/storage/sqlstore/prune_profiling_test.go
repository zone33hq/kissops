// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestCompactRemovesOldProfilingData exercises the two profiling deletes.
// They live in Compact, not Prune: they are instance-wide diagnostics on a
// fixed 90-day retention, not tenant data on a per-org policy. Coarse (day-scale) fixtures alone can't tell hourBucketFmt and
// timeFmt apart: both layouts agree down to the hour and only diverge below
// it, so a row 120 days old or 1 hour old is unambiguous under either
// format. The load-bearing fixtures here sit within minutes of the 90-day
// cutoff, straddling the hour boundary, so that formatting the cutoff with
// the wrong constant for a given table flips the outcome for that row.
func TestCompactRemovesOldProfilingData(t *testing.T) {
	s, db := newTestStore(t)
	ctx := context.Background()
	events := NewEventStore(db)

	// Compact takes its clock as a parameter, so the fixtures and the cutoff
	// derive from one injected instant — no reliance on two time.Now() calls
	// landing close together.
	now := time.Now().UTC()
	cutoff := now.Add(-90 * 24 * time.Hour)
	cutoffHour := cutoff.Truncate(time.Hour)
	subHour := cutoff.Sub(cutoffHour) // how far cutoff sits into its hour

	old := now.Add(-120 * 24 * time.Hour)
	recent := now.Add(-1 * time.Hour)

	// boundaryHourBucket sits exactly on the cutoff's hour. Compact's route-
	// timing cutoff (formatted with hourBucketFmt) floors to this same
	// value, so hour_bucket < cutoff is false — this row must survive.
	// Swap the format to timeFmt (which keeps cutoff's real minutes/
	// seconds, almost always > :00:00) and hour_bucket < cutoff flips to
	// true, deleting a row that should have survived.
	boundaryHourBucket := cutoffHour

	// justInsideCutoff sits strictly between the floor of the cutoff hour
	// and the cutoff instant itself. Under the correct timeFmt comparison
	// it is older than cutoff and must be pruned. Swap the format to
	// hourBucketFmt (which floors cutoff back to cutoffHour) and this row
	// is no longer < the (floored) cutoff, surviving when it shouldn't.
	justInsideCutoff := cutoffHour.Add(subHour / 2)

	r := domain.RouteTimingRow{OrgID: "org_1", Route: "GET /errors", HourBucket: old, SampleCount: 1, SumMS: 1, MaxMS: 1}
	r.Buckets[0] = 1
	rRecent := r
	rRecent.HourBucket = recent
	rBoundary := r
	rBoundary.HourBucket = boundaryHourBucket
	if err := s.UpsertRouteTimings(ctx, []domain.RouteTimingRow{r, rRecent, rBoundary}); err != nil {
		t.Fatalf("upsert timings: %v", err)
	}

	mkProfile := func(at time.Time) {
		t.Helper()
		if err := s.InsertStorageProfile(ctx, &domain.StorageProfile{
			Engine: "sqlite", CapturedAt: at,
			Tables: []domain.TableProfile{{Table: "logs", RowCount: 1, DataBytes: 1, IndexBytes: 1}},
		}); err != nil {
			t.Fatalf("insert profile at %v: %v", at, err)
		}
	}
	mkProfile(old)
	mkProfile(justInsideCutoff)

	if _, err := events.Compact(ctx, now); err != nil {
		t.Fatalf("Compact: %v", err)
	}

	rows, err := s.ListRouteTimings(ctx, "org_1", old.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("ListRouteTimings: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d timing rows after prune, want 2 (recent + boundary): %+v", len(rows), rows)
	}
	var sawBoundary, sawRecent bool
	for _, row := range rows {
		switch {
		case row.HourBucket.Equal(boundaryHourBucket):
			sawBoundary = true
		case row.HourBucket.Equal(recent.Truncate(time.Hour)):
			sawRecent = true
		}
	}
	if !sawBoundary {
		t.Error("boundary-hour timing row (hour_bucket == cutoff hour) was pruned but should have survived — check route-timing cutoff uses hourBucketFmt")
	}
	if !sawRecent {
		t.Error("recent timing row was pruned but should have survived")
	}

	prof, err := s.LatestStorageProfile(ctx)
	if err != nil {
		t.Fatalf("LatestStorageProfile: %v", err)
	}
	if prof != nil {
		t.Errorf("a storage profile survived prune (want none left): %+v — if this is the just-inside-cutoff fixture, check storage-profile cutoff uses timeFmt", prof)
	}
}
