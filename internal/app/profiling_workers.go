// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/metrics"
)

// routeTimingStore is the narrow MetaStore surface the flush worker needs.
type routeTimingStore interface {
	UpsertRouteTimings(ctx context.Context, rows []domain.RouteTimingRow) error
}

// profileStore is the narrow MetaStore surface the scan worker needs.
type profileStore interface {
	InsertStorageProfile(ctx context.Context, p *domain.StorageProfile) error
}

// flushRouteTimings drains rt and writes the batch. On write failure the batch
// is merged back into rt rather than retried: the SQL upsert is additive, so
// retrying the same statement would double-count.
func flushRouteTimings(ctx context.Context, rt *metrics.RouteTimer, store routeTimingStore, hour time.Time) error {
	rows := rt.Drain(hour.UTC().Truncate(time.Hour))
	if len(rows) == 0 {
		return nil
	}
	if err := store.UpsertRouteTimings(ctx, rows); err != nil {
		rt.Merge(rows)
		return err
	}
	return nil
}

// RunRouteFlush flushes accumulated route timings every interval, and once more
// on shutdown so the final partial hour is not lost.
func RunRouteFlush(ctx context.Context, rt *metrics.RouteTimer, store routeTimingStore, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := flushRouteTimings(fctx, rt, store, time.Now().UTC()); err != nil {
				slog.Error("profiling: final route flush failed, route timing data lost", "err", err)
			}
			cancel()
			return
		case <-t.C:
			if err := flushRouteTimings(ctx, rt, store, time.Now().UTC()); err != nil {
				slog.Warn("profiling: route flush failed, retried next interval", "err", err)
			}
		}
	}
}

// profileScanTimeout bounds a single storage scan against every caller,
// regardless of what context that caller passed in. dbstat walks every page
// of the file with no natural stopping point of its own; without an internal
// deadline here, a wedged scan (huge file, stuck syscall) can never be
// interrupted — and usage.go's Refresh handler deliberately calls in with a
// context.WithoutCancel context that never expires on its own, precisely so a
// client disconnect doesn't abort a scan the server wants to finish. Wrapping
// the incoming context with WithTimeout here still fires on schedule even
// when the parent is uncancellable, so every caller gets the same bound.
const profileScanTimeout = 10 * time.Minute

// initialProfileScanDelay staggers the very first scan away from the coldest,
// busiest moment of the process's life — immediately after a deploy, when
// every request is also paying connection/cache warmup cost. RunProfileScans
// waits this long before its first scan instead of firing at t=0.
const initialProfileScanDelay = 2 * time.Minute

// ProfileScanner runs storage scans, enforcing a shared minimum interval so the
// /usage Refresh button cannot be used to hammer a multi-minute full-file scan.
// The throttle is process-wide, not per-user: per-user would let N members
// trigger N concurrent scans.
type ProfileScanner struct {
	profilers   []domain.StorageProfiler
	store       profileStore
	minInterval time.Duration

	mu       sync.Mutex
	last     time.Time
	inFlight bool
}

func NewProfileScanner(profilers []domain.StorageProfiler, store profileStore, minInterval time.Duration) *ProfileScanner {
	return &ProfileScanner{profilers: profilers, store: store, minInterval: minInterval}
}

// ScanIfDue runs a scan when the throttle window has elapsed and no scan is
// already running. Reports whether it ran.
func (s *ProfileScanner) ScanIfDue(ctx context.Context) (bool, error) {
	s.mu.Lock()
	if s.inFlight || (!s.last.IsZero() && time.Since(s.last) < s.minInterval) {
		s.mu.Unlock()
		return false, nil
	}
	s.inFlight = true
	s.mu.Unlock()

	err := s.scan(ctx)

	s.mu.Lock()
	s.inFlight = false
	if err == nil {
		s.last = time.Now()
	}
	s.mu.Unlock()
	return err == nil, err
}

// NextAllowed reports when the next scan may run.
func (s *ProfileScanner) NextAllowed() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last.IsZero() {
		return time.Time{}
	}
	return s.last.Add(s.minInterval)
}

// scan profiles every registered engine and persists each result. One failing
// engine does not abort the others: a partial picture beats none. Bounded by
// profileScanTimeout regardless of what ctx the caller passed in.
func (s *ProfileScanner) scan(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, profileScanTimeout)
	defer cancel()

	var firstErr error
	for _, p := range s.profilers {
		prof, err := p.ProfileStorage(ctx)
		if err != nil {
			slog.Warn("profiling: storage scan failed, one engine skipped this pass", "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := s.store.InsertStorageProfile(ctx, prof); err != nil {
			slog.Warn("profiling: persist scan failed, one engine's result lost this pass", "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// RunProfileScans waits initialDelay, scans once, then scans every interval
// thereafter. Returns early without scanning at all if ctx is cancelled during
// the initial wait (e.g. a fast shutdown right after startup).
func RunProfileScans(ctx context.Context, s *ProfileScanner, initialDelay, interval time.Duration) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(initialDelay):
	}
	if _, err := s.ScanIfDue(ctx); err != nil {
		slog.Error("profiling: initial scan pass failed", "err", err)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.ScanIfDue(ctx); err != nil {
				slog.Error("profiling: scheduled scan pass failed", "err", err)
			}
		}
	}
}
