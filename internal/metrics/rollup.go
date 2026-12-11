// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"context"
	"log/slog"
	"time"
)

// rollupOverlap is how far back each tick re-aggregates. The UPSERT recomputes
// an hour's totals rather than adding to them, so overlapping is free and it
// covers the case where the app was down when an hour closed. Three hours
// keeps a restart or a missed tick from leaving a permanent hole without
// making the scan unbounded.
const rollupOverlap = 3 * time.Hour

// RollupStore is the slice of domain.TransactionStore this worker needs.
type RollupStore interface {
	RollupTransactionsBetween(ctx context.Context, since, before time.Time) error
}

// RollupWorker aggregates closed hours of transaction_events into
// transaction_rollup_hourly. It runs on its own ticker rather than inside the
// pruner's 24h tick, so the rollup stays current and the two jobs don't share
// one long transaction on the app's single SQLite connection.
//
// Before this existed the rollup only ran once a day as the pruner's first
// step; on the test VM that left transaction_rollup_hourly's newest bucket at
// 2026-07-07 while raw data ran to 2026-07-29, so the Endpoints page's
// "Δ vs 7d" column had nothing to compare against.
type RollupWorker struct {
	store    RollupStore
	interval time.Duration
	now      func() time.Time
}

func NewRollupWorker(store RollupStore, interval time.Duration) *RollupWorker {
	if interval <= 0 {
		interval = time.Hour
	}
	return &RollupWorker{store: store, interval: interval, now: time.Now}
}

func (w *RollupWorker) tick(ctx context.Context) {
	before := w.now().UTC().Truncate(time.Hour)
	since := before.Add(-rollupOverlap)
	if err := w.store.RollupTransactionsBetween(ctx, since, before); err != nil {
		slog.Warn("metrics: rollup failed, next tick re-covers the window", "since", since, "before", before, "err", err)
	}
}

func (w *RollupWorker) Run(ctx context.Context) {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	w.tick(ctx) // don't leave the rollup stale for a full interval after boot
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.tick(ctx)
		}
	}
}
