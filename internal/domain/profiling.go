// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"math"
	"time"
)

// LatencyBucketBounds are the inclusive upper bounds, in milliseconds, of the
// route-timing histogram. Index 10 (one past the last bound) is the +Inf
// overflow bucket.
var LatencyBucketBounds = [10]int64{5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000}

// LatencyBucketCount is the total number of buckets: bounds + overflow.
const LatencyBucketCount = 11

// BucketFor returns the histogram index for a duration in milliseconds.
func BucketFor(ms int64) int {
	for i, b := range LatencyBucketBounds {
		if ms <= b {
			return i
		}
	}
	return LatencyBucketCount - 1
}

// RouteTimingRow is one (org, route, hour) aggregate of page render latency.
// Buckets are stored as separate additive counters so that N app instances can
// merge into the same row with a pure SQL upsert (see spec D8).
type RouteTimingRow struct {
	OrgID       OrgID
	Route       string
	HourBucket  time.Time
	SampleCount int64
	SumMS       int64
	MaxMS       int64
	Buckets     [LatencyBucketCount]int64
}

// Percentile returns the p-th percentile latency in ms (p in 0..1).
//
// It reports the upper bound of the bucket containing the p-th sample rather
// than interpolating inside it: with coarse buckets, interpolation invents
// precision the data does not have. Samples landing in the overflow bucket
// report MaxMS, the only real number available up there.
func (r RouteTimingRow) Percentile(p float64) int64 {
	if r.SampleCount == 0 {
		return 0
	}
	target := int64(math.Ceil(p * float64(r.SampleCount)))
	var cum int64
	for i := 0; i < LatencyBucketCount; i++ {
		cum += r.Buckets[i]
		if cum >= target {
			if i == LatencyBucketCount-1 {
				return r.MaxMS
			}
			return LatencyBucketBounds[i]
		}
	}
	return r.MaxMS
}

// MeanMS returns the arithmetic mean latency, 0 when there are no samples.
func (r RouteTimingRow) MeanMS() int64 {
	if r.SampleCount == 0 {
		return 0
	}
	return r.SumMS / r.SampleCount
}

// TableProfile is the live on-disk footprint of one table.
//
// IndexBytes is engine-specific by necessity: SQLite reports separate index
// btrees, Postgres reports pg_indexes_size, and ClickHouse has no equivalent
// concept — there it means primary-key marks plus skip indexes. The UI labels
// the column per engine; the numbers are not comparable across engines.
type TableProfile struct {
	Table      string
	RowCount   int64
	DataBytes  int64
	IndexBytes int64
}

// TotalBytes is data plus index footprint.
func (t TableProfile) TotalBytes() int64 { return t.DataBytes + t.IndexBytes }

// StorageProfile is one point-in-time scan of a single storage engine.
type StorageProfile struct {
	Engine           string // "sqlite" | "postgres" | "clickhouse"
	CapturedAt       time.Time
	Tables           []TableProfile
	TotalBytes       int64
	ReclaimableBytes int64
}

// StorageProfileRun is a persisted StorageProfile header, without table rows.
type StorageProfileRun struct {
	ID               string
	Engine           string
	CapturedAt       time.Time
	TotalBytes       int64
	ReclaimableBytes int64
}

// StorageProfiler reports live per-table storage for one engine. The SaaS
// topology registers two (Postgres for meta, ClickHouse for events); the
// self-hosted topology registers one.
type StorageProfiler interface {
	ProfileStorage(ctx context.Context) (*StorageProfile, error)
}
