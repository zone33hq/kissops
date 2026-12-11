// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"context"
	"testing"
	"time"
)

func TestMetricsSampleShape(t *testing.T) {
	c := NewMetricsCollector("/")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := c.Sample(ctx)
	if s.Timestamp.IsZero() || time.Since(s.Timestamp) > time.Minute {
		t.Errorf("timestamp = %v", s.Timestamp)
	}
	for name, v := range map[string]float64{"cpu": s.CPUPct, "mem": s.MemPct, "disk": s.DiskPct, "inodes": s.InodesPct, "swap": s.SwapPct} {
		if v < 0 || v > 100 {
			t.Errorf("%s pct out of range: %v", name, v)
		}
	}
	if s.LoadAvg1 < 0 || s.LoadAvg5 < 0 || s.LoadAvg15 < 0 {
		t.Errorf("negative load: %v %v %v", s.LoadAvg1, s.LoadAvg5, s.LoadAvg15)
	}
	// Second sample: net rates are deltas and must not be negative.
	s2 := c.Sample(ctx)
	if s2.NetRxBps < 0 || s2.NetTxBps < 0 {
		t.Errorf("negative net rate: rx=%v tx=%v", s2.NetRxBps, s2.NetTxBps)
	}
}
