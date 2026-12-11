// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "testing"

func TestBucketFor(t *testing.T) {
	cases := []struct {
		ms   int64
		want int
	}{
		{0, 0}, {5, 0}, {6, 1}, {10, 1}, {11, 2},
		{5000, 9}, {5001, 10}, {999999, 10},
	}
	for _, c := range cases {
		if got := BucketFor(c.ms); got != c.want {
			t.Errorf("BucketFor(%d) = %d, want %d", c.ms, got, c.want)
		}
	}
}

func TestPercentile(t *testing.T) {
	var r RouteTimingRow
	// 100 samples: 90 in bucket 0 (<=5ms), 10 in bucket 4 (<=100ms).
	r.Buckets[0] = 90
	r.Buckets[4] = 10
	r.SampleCount = 100
	r.MaxMS = 97

	if got := r.Percentile(0.50); got != 5 {
		t.Errorf("p50 = %d, want 5", got)
	}
	if got := r.Percentile(0.95); got != 100 {
		t.Errorf("p95 = %d, want 100", got)
	}
}

func TestPercentileOverflowUsesMax(t *testing.T) {
	var r RouteTimingRow
	r.Buckets[10] = 3
	r.SampleCount = 3
	r.MaxMS = 8123
	if got := r.Percentile(0.95); got != 8123 {
		t.Errorf("p95 = %d, want 8123 (MaxMS)", got)
	}
}

func TestPercentileEmpty(t *testing.T) {
	var r RouteTimingRow
	if got := r.Percentile(0.95); got != 0 {
		t.Errorf("p95 on empty = %d, want 0", got)
	}
}
