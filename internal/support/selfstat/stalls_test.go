// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfstat

import (
	"testing"
	"time"
)

func TestStalls(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	day := int64(24 * time.Hour / time.Millisecond)
	minute := int64(time.Minute / time.Millisecond)
	booted := now.Add(-72 * time.Hour)

	for _, tc := range []struct {
		name    string
		beats   []BeatRecord
		started time.Time
		want    []string
	}{
		{"healthy", []BeatRecord{
			{Name: "pruner", At: now.Add(-3 * time.Hour), Fields: map[string]int64{"period_ms": day}},
			{Name: "partitions", At: now.Add(-10 * time.Minute), Fields: map[string]int64{"period_ms": 60 * minute}},
			{Name: "uptime", At: now, Fields: map[string]int64{"period_ms": minute, "duration_ms": 5000}},
		}, booted, nil},
		{"prune failed", []BeatRecord{
			{Name: "pruner", At: now, ErrType: "*fmt.wrapError", Fields: map[string]int64{"period_ms": day}},
		}, booted, []string{"pruner"}},
		{"prune stale", []BeatRecord{
			{Name: "pruner", At: now.Add(-49 * time.Hour), Fields: map[string]int64{"period_ms": day}},
		}, booted, []string{"pruner"}},
		{"never pruned after two days up", nil, booted, []string{"pruner"}},
		{"never pruned, just booted", nil, now.Add(-time.Hour), nil},
		{"compact failed", []BeatRecord{
			{Name: "pruner", At: now, ErrType: "*errors.errorString", Fields: map[string]int64{"period_ms": day, "compact_failed": 1}},
		}, booted, []string{"compact", "pruner"}},
		{"partitions ensure failed", []BeatRecord{
			{Name: "pruner", At: now, Fields: map[string]int64{"period_ms": day}},
			{Name: "partitions", At: now, ErrType: "*fmt.wrapError", Fields: map[string]int64{"period_ms": 60 * minute}},
		}, booted, []string{"partitions"}},
		{"rows in default partition", []BeatRecord{
			{Name: "pruner", At: now, Fields: map[string]int64{"period_ms": day}},
			{Name: "partitions", At: now, Fields: map[string]int64{"period_ms": 60 * minute, "default_rows": 12}},
		}, booted, []string{"partitions"}},
		{"uptime overran", []BeatRecord{
			{Name: "pruner", At: now, Fields: map[string]int64{"period_ms": day}},
			{Name: "uptime", At: now, Fields: map[string]int64{"period_ms": minute, "duration_ms": 68000}},
		}, booted, []string{"uptime"}},
		{"uptime cut short by shutdown", []BeatRecord{
			{Name: "pruner", At: now, Fields: map[string]int64{"period_ms": day}},
			{Name: "uptime", At: now, Fields: map[string]int64{"period_ms": minute, "duration_ms": 68000, "cancelled": 1}},
		}, booted, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Stalls(tc.beats, tc.started, now)
			var names []string
			for _, s := range got {
				names = append(names, s.Signal)
				if s.Summary == "" {
					t.Errorf("%s: empty summary", s.Signal)
				}
			}
			if len(names) != len(tc.want) {
				t.Fatalf("signals = %v, want %v", names, tc.want)
			}
			for i := range names {
				if names[i] != tc.want[i] {
					t.Fatalf("signals = %v, want %v", names, tc.want)
				}
			}
		})
	}
}
