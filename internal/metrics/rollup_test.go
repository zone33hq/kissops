// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeRollupStore is written by the worker goroutine and read by the test
// goroutine in TestRollupWorker_RunTicksImmediately, so its recording is
// mutex-guarded. Without this the -race build reports a genuine data race on
// every run — in the fake, not in RollupWorker.
type fakeRollupStore struct {
	mu    sync.Mutex
	calls [][2]time.Time
}

func (f *fakeRollupStore) RollupTransactionsBetween(_ context.Context, since, before time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, [2]time.Time{since, before})
	return nil
}

func (f *fakeRollupStore) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRollupStore) call(i int) [2]time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[i]
}

// TestRollupWorker_RollsUpBoundedWindow pins that each tick aggregates a
// bounded, hour-aligned range with overlap — never the whole table.
func TestRollupWorker_RollsUpBoundedWindow(t *testing.T) {
	f := &fakeRollupStore{}
	w := NewRollupWorker(f, time.Hour)
	now := time.Date(2026, 7, 29, 12, 34, 0, 0, time.UTC)
	w.now = func() time.Time { return now }

	w.tick(context.Background())

	if f.callCount() != 1 {
		t.Fatalf("want 1 rollup call, got %d", f.callCount())
	}
	c := f.call(0)
	since, before := c[0], c[1]
	if !before.Equal(now.Truncate(time.Hour)) {
		t.Errorf("before = %v, want the current hour boundary %v", before, now.Truncate(time.Hour))
	}
	if want := now.Truncate(time.Hour).Add(-rollupOverlap); !since.Equal(want) {
		t.Errorf("since = %v, want %v", since, want)
	}
}

// TestRollupWorker_RunTicksImmediately guards that a restart doesn't leave the
// rollup stale for a full interval — the "Δ vs 7d" column reads this table.
func TestRollupWorker_RunTicksImmediately(t *testing.T) {
	f := &fakeRollupStore{}
	w := NewRollupWorker(f, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.Run(ctx)
		close(done)
	}()

	deadline := time.After(2 * time.Second)
	for {
		if f.callCount() > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("Run did not roll up before waiting a full interval")
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	cancel()
	<-done
}
