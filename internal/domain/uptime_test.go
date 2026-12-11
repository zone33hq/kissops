// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"testing"
	"time"
)

func TestUptimeWindowPctIsFlooredNotRounded(t *testing.T) {
	// 19989 ok out of 20000 is 99.945%. Rounding would publish 99.95% — the
	// exact target — for a window that missed it. Flooring publishes 99.94%.
	w := UptimeWindow{OKs: 19989, Fails: 11}
	if got := w.UptimePct(); got != 99.94 {
		t.Errorf("UptimePct() = %v, want 99.94 (floored, not rounded)", got)
	}
}

func TestUptimeWindowPctPerfectAndEmpty(t *testing.T) {
	if got := (UptimeWindow{OKs: 10}).UptimePct(); got != 100 {
		t.Errorf("all ok: UptimePct() = %v, want 100", got)
	}
	// No samples must not read as 100%: nothing was measured.
	empty := UptimeWindow{}
	if empty.HasData() {
		t.Error("empty window: HasData() = true, want false")
	}
	if got := empty.UptimePct(); got != 0 {
		t.Errorf("empty window: UptimePct() = %v, want 0", got)
	}
}

func TestUptimeWindowPercentileUsesBucketUpperBound(t *testing.T) {
	w := UptimeWindow{OKs: 100, SumMS: 5000, MaxMS: 900}
	w.Buckets[4] = 95 // <=100ms
	w.Buckets[6] = 5  // <=500ms
	if got := w.Percentile(0.5); got != 100 {
		t.Errorf("p50 = %d, want 100", got)
	}
	if got := w.Percentile(0.99); got != 500 {
		t.Errorf("p99 = %d, want 500", got)
	}
	if got := w.MeanMS(); got != 50 {
		t.Errorf("MeanMS() = %d, want 50", got)
	}
}

func TestUptimeWindowErrorBudget(t *testing.T) {
	// 99.95% over 90 days at one probe per minute: 129,600 samples, so the
	// budget is 64.8 failed probes ≈ 64.8 minutes.
	w := UptimeWindow{OKs: 129_580, Fails: 20}
	left := w.BudgetLeft(99.95, time.Minute)
	if want := 44*time.Minute + 48*time.Second; left != want {
		t.Errorf("BudgetLeft = %v, want %v", left, want)
	}
	// Overspent budgets report a negative duration, not zero: "how far over"
	// is the number an operator needs.
	over := UptimeWindow{OKs: 129_500, Fails: 100}.BudgetLeft(99.95, time.Minute)
	if over >= 0 {
		t.Errorf("BudgetLeft with budget blown = %v, want negative", over)
	}
	// No target set means no budget to report.
	if got := w.BudgetLeft(0, time.Minute); got != 0 {
		t.Errorf("BudgetLeft with no target = %v, want 0", got)
	}
}
