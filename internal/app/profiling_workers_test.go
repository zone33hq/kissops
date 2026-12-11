// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/metrics"
)

type fakeRouteStore struct {
	rows []domain.RouteTimingRow
	err  error
}

func (f *fakeRouteStore) UpsertRouteTimings(_ context.Context, rows []domain.RouteTimingRow) error {
	if f.err != nil {
		return f.err
	}
	f.rows = append(f.rows, rows...)
	return nil
}

func TestFlushRouteTimingsWritesAndEmpties(t *testing.T) {
	rt := metrics.NewRouteTimer(10)
	rt.Observe("org_1", "GET /errors", 12)
	store := &fakeRouteStore{}

	if err := flushRouteTimings(context.Background(), rt, store, time.Now().UTC()); err != nil {
		t.Fatalf("flushRouteTimings: %v", err)
	}
	if len(store.rows) != 1 || store.rows[0].SampleCount != 1 {
		t.Fatalf("store got %+v, want one row with 1 sample", store.rows)
	}
	// Timer must be empty now.
	if again := rt.Drain(time.Now().UTC()); len(again) != 0 {
		t.Errorf("timer still holds %d rows after successful flush", len(again))
	}
}

func TestFlushRouteTimingsRestoresOnFailure(t *testing.T) {
	rt := metrics.NewRouteTimer(10)
	rt.Observe("org_1", "GET /errors", 12)
	rt.Observe("org_1", "GET /errors", 20)
	store := &fakeRouteStore{err: errors.New("db down")}

	if err := flushRouteTimings(context.Background(), rt, store, time.Now().UTC()); err == nil {
		t.Fatal("expected error")
	}
	// Counts must be back in the timer, not lost and not double-counted.
	rows := rt.Drain(time.Now().UTC())
	if len(rows) != 1 || rows[0].SampleCount != 2 || rows[0].SumMS != 32 {
		t.Errorf("after failed flush timer holds %+v, want 1 row/2 samples/32ms", rows)
	}
}

type fakeProfiler struct {
	calls int
}

func (f *fakeProfiler) ProfileStorage(context.Context) (*domain.StorageProfile, error) {
	f.calls++
	return &domain.StorageProfile{
		Engine: "fake", CapturedAt: time.Now().UTC(),
		Tables: []domain.TableProfile{{Table: "logs", RowCount: 1, DataBytes: 10, IndexBytes: 5}},
	}, nil
}

type fakeProfileStore struct{ saved int }

func (f *fakeProfileStore) InsertStorageProfile(context.Context, *domain.StorageProfile) error {
	f.saved++
	return nil
}

func TestProfileScannerThrottles(t *testing.T) {
	prof := &fakeProfiler{}
	store := &fakeProfileStore{}
	sc := NewProfileScanner([]domain.StorageProfiler{prof}, store, time.Hour)

	ran, err := sc.ScanIfDue(context.Background())
	if err != nil || !ran {
		t.Fatalf("first ScanIfDue = (%v, %v), want (true, nil)", ran, err)
	}
	ran, err = sc.ScanIfDue(context.Background())
	if err != nil {
		t.Fatalf("second ScanIfDue error: %v", err)
	}
	if ran {
		t.Error("second ScanIfDue ran inside the throttle window, want skipped")
	}
	if prof.calls != 1 || store.saved != 1 {
		t.Errorf("profiler calls=%d saved=%d, want 1 and 1", prof.calls, store.saved)
	}
}

// deadlineProfiler records whatever deadline (if any) the context it was
// called with carries, so a test can assert on the bound without waiting out
// a real 10-minute timeout.
type deadlineProfiler struct {
	deadline    time.Time
	hasDeadline bool
}

func (p *deadlineProfiler) ProfileStorage(ctx context.Context) (*domain.StorageProfile, error) {
	p.deadline, p.hasDeadline = ctx.Deadline()
	return &domain.StorageProfile{Engine: "fake", CapturedAt: time.Now().UTC()}, nil
}

// TestProfileScannerBoundsScanWithTimeout guards the fix for the final
// whole-branch review's I5: a scan had no deadline at all, so a wedged dbstat
// pass could never be interrupted. This deliberately hands ScanIfDue an
// uncancellable context.WithoutCancel — exactly what usage.go's Refresh
// handler passes on purpose, to survive a client disconnect — and asserts the
// scan is bounded anyway. The bound must come from the scanner itself, not
// from whatever the caller happened to pass in.
func TestProfileScannerBoundsScanWithTimeout(t *testing.T) {
	prof := &deadlineProfiler{}
	store := &fakeProfileStore{}
	sc := NewProfileScanner([]domain.StorageProfiler{prof}, store, time.Hour)

	ctx := context.WithoutCancel(context.Background())
	if _, err := sc.ScanIfDue(ctx); err != nil {
		t.Fatalf("ScanIfDue: %v", err)
	}
	if !prof.hasDeadline {
		t.Fatal("scan ran with no deadline at all; want it bounded by profileScanTimeout regardless of the caller's context")
	}
	remaining := time.Until(prof.deadline)
	if remaining <= 0 || remaining > profileScanTimeout {
		t.Errorf("deadline is %v from now, want in (0, %v]", remaining, profileScanTimeout)
	}
}

// signalingProfiler reports each ProfileStorage call over a channel instead of
// a plain counter, so a concurrent test goroutine can observe scan timing
// without racing on a shared field (relevant under -race, per repo policy).
type signalingProfiler struct {
	scanned chan struct{}
}

func (p *signalingProfiler) ProfileStorage(context.Context) (*domain.StorageProfile, error) {
	p.scanned <- struct{}{}
	return &domain.StorageProfile{Engine: "fake", CapturedAt: time.Now().UTC()}, nil
}

// TestRunProfileScansDelaysInitialScan guards the fix for I5's other half: a
// scan used to fire at t=0, the coldest and busiest moment right after a
// deploy. RunProfileScans must wait initialDelay before its first scan.
func TestRunProfileScansDelaysInitialScan(t *testing.T) {
	prof := &signalingProfiler{scanned: make(chan struct{}, 4)}
	store := &fakeProfileStore{}
	sc := NewProfileScanner([]domain.StorageProfiler{prof}, store, time.Hour)

	const initialDelay = 60 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Time the scan itself rather than racing a shorter timer against it: under
	// a loaded -race run the test's own timer can fire late, both channels are
	// ready together, and select picks at random. A timer never fires early, so
	// elapsed below initialDelay can only mean the delay was skipped.
	start := time.Now()
	go RunProfileScans(ctx, sc, initialDelay, time.Hour)

	select {
	case <-prof.scanned:
		if elapsed := time.Since(start); elapsed < initialDelay {
			t.Fatalf("scan ran after %v, before initialDelay (%v) elapsed", elapsed, initialDelay)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not run after initialDelay elapsed")
	}
}
