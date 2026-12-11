// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"context"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	psnet "github.com/shirou/gopsutil/v4/net"
	"github.com/zone33hq/kissops/internal/domain"
)

// MetricsCollector samples host metrics. Holds the previous net counters so
// it can compute bytes-per-second between ticks.
type MetricsCollector struct {
	diskPath    string
	mu          sync.Mutex
	prevRxBytes uint64
	prevTxBytes uint64
	prevAt      time.Time
}

// NewMetricsCollector accepts the filesystem path used for disk sampling.
// Pass "/" for bare-metal hosts, "/host" when running in a container with
// the host root bind-mounted there.
func NewMetricsCollector(diskPath string) *MetricsCollector {
	if diskPath == "" {
		diskPath = "/"
	}
	return &MetricsCollector{diskPath: diskPath}
}

// Sample returns one MetricSample. CPU% requires a 250ms sampling interval
// (gopsutil's first call returns 0 when given duration=0, so we always
// supply a non-zero window).
func (m *MetricsCollector) Sample(ctx context.Context) domain.MetricSample {
	now := time.Now().UTC()
	sample := domain.MetricSample{Timestamp: now}

	if pcts, err := cpu.PercentWithContext(ctx, 250*time.Millisecond, false); err == nil && len(pcts) > 0 {
		sample.CPUPct = pcts[0]
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		sample.MemPct = vm.UsedPercent
	}
	if sm, err := mem.SwapMemoryWithContext(ctx); err == nil {
		sample.SwapPct = sm.UsedPercent
	}
	if du, err := disk.UsageWithContext(ctx, m.diskPath); err == nil {
		sample.DiskPct = du.UsedPercent
		if du.InodesTotal > 0 {
			sample.InodesPct = float64(du.InodesUsed) / float64(du.InodesTotal) * 100.0
		}
	}
	if l, err := load.AvgWithContext(ctx); err == nil {
		sample.LoadAvg1 = l.Load1
		sample.LoadAvg5 = l.Load5
		sample.LoadAvg15 = l.Load15
	}
	if counters, err := psnet.IOCountersWithContext(ctx, false); err == nil && len(counters) > 0 {
		rx := counters[0].BytesRecv
		tx := counters[0].BytesSent
		m.mu.Lock()
		if !m.prevAt.IsZero() {
			elapsed := now.Sub(m.prevAt).Seconds()
			if elapsed > 0 {
				if rx >= m.prevRxBytes {
					sample.NetRxBps = float64(rx-m.prevRxBytes) / elapsed
				}
				if tx >= m.prevTxBytes {
					sample.NetTxBps = float64(tx-m.prevTxBytes) / elapsed
				}
			}
		}
		m.prevRxBytes = rx
		m.prevTxBytes = tx
		m.prevAt = now
		m.mu.Unlock()
	}
	if containers, err := Docker(ctx); err == nil {
		sample.Containers = containers
	}
	return sample
}
