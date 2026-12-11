// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"math"
	"time"
)

// UptimeWindow is one monitor's uptime and latency over a span of days, summed
// from ping_rollup_daily. One day or ninety: the shape is the same, because
// summing the daily rows is the only arithmetic a window needs.
//
// OKs+Fails is the availability denominator. SumMS, MaxMS and Buckets describe
// the successful probes alone — a timed-out probe's duration measures the
// timeout setting, not the service.
type UptimeWindow struct {
	MonitorID PingMonitorID
	OKs       int64
	Fails     int64
	SumMS     int64
	MaxMS     int64
	Buckets   [LatencyBucketCount]int64
	// Unmeasured and Maintenance are the two kinds of excluded sample. Neither
	// is in OKs+Fails; both are published next to the percentage, because a
	// figure with hidden exclusions is worth less than no figure.
	Unmeasured  int64
	Maintenance int64
}

// Samples is how many probe results the window is computed from. Probes that
// never ran — the instance was down, the monitor is younger than the window —
// are in neither term, which is why this number is published next to the
// percentage: a thin window is visibly thin.
func (w UptimeWindow) Samples() int64 { return w.OKs + w.Fails }

// HasData reports whether anything was measured at all.
func (w UptimeWindow) HasData() bool { return w.Samples() > 0 }

// UptimePct is measured availability as a percentage, floored to two decimals.
//
// Floored, never rounded: 99.945% must publish as 99.94%, because rounding it
// to 99.95% would claim a target the window actually missed. Returns 0 for a
// window with no samples — callers check HasData first and show "no data";
// silence must never read as 100%.
func (w UptimeWindow) UptimePct() float64 {
	n := w.Samples()
	if n == 0 {
		return 0
	}
	return math.Floor(float64(w.OKs)/float64(n)*100*100) / 100
}

// Percentile returns the p-th percentile latency in ms over successful probes,
// as the upper bound of the containing bucket. Delegates to RouteTimingRow so
// there is one percentile implementation in the codebase, not two.
func (w UptimeWindow) Percentile(p float64) int64 { return w.timing().Percentile(p) }

// MeanMS is the mean latency of successful probes.
func (w UptimeWindow) MeanMS() int64 { return w.timing().MeanMS() }

func (w UptimeWindow) timing() RouteTimingRow {
	return RouteTimingRow{SampleCount: w.OKs, SumMS: w.SumMS, MaxMS: w.MaxMS, Buckets: w.Buckets}
}

// BudgetLeft is how much error budget remains against an SLO target, expressed
// as time: a target of 99.95 allows 0.05% of samples to fail, and each sample
// stands for perSample of wall clock (one probe per minute at the current
// cadence). Negative when the budget is blown — how far over is the number an
// operator needs. Zero when no target is set.
func (w UptimeWindow) BudgetLeft(targetPct float64, perSample time.Duration) time.Duration {
	if targetPct <= 0 || targetPct > 100 || !w.HasData() {
		return 0
	}
	allowed := float64(w.Samples()) * (100 - targetPct) / 100
	// Rounded to the whole second: the percentage arithmetic lands a hair
	// below exact values (64.8 samples of a minute comes out as 2687.999…s),
	// and a budget is read in minutes anyway.
	secs := (allowed - float64(w.Fails)) * perSample.Seconds()
	return time.Duration(math.Round(secs)) * time.Second
}

// UptimeDay is one calendar day of a monitor's rollup: the window for that day
// plus which day it was. The status page's 90 cells are a slice of these.
type UptimeDay struct {
	Day time.Time
	UptimeWindow
}
