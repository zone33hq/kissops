// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// TransactionAggregator buffers TransactionEvents in memory keyed by
// (org, project, name, method) and periodically flushes one row per key to
// the wrapped TransactionStore. Replaces N per-request inserts with one
// per-window insert; the row carries Hits/Errors/DurationMs as window sums.
//
// Wire it in front of EventStore via bus.WithTransactionStore(aggregator).
// Run its goroutine via go agg.Run(ctx). When ctx is cancelled, Run performs
// a final flush against a short detached context so in-memory windows aren't
// lost on graceful shutdown.
type TransactionAggregator struct {
	next     domain.TransactionStore // sink for flushed rows (usually *sqlite.EventStore)
	interval time.Duration

	mu      sync.Mutex
	windows map[aggKey]*aggWindow

	now   func() time.Time // injectable for tests
	newID func() string    // injectable for tests
}

// OtherRouteName is the synthetic route the long tail folds into once a
// project exceeds maxRoutesPerProject in one window.
const OtherRouteName = "<other>"

// maxRoutesPerProject bounds how many distinct routes one project can emit per
// flush. It matches the Endpoints page's own LIMIT 200 — a route outside the
// top 200 by hits is not something the UI would have shown anyway.
//
// Without this, row volume is unbounded in a site's URL space: scanner traffic
// against a public site turns every probed path into a row per window and a
// permanent hourly rollup row. Request volume alone is already safe, because
// the in-memory window collapses N requests per route into one row.
const maxRoutesPerProject = 200

type aggKey struct {
	OrgID, ProjectID, Name, Method string
}

type aggWindow struct {
	hits   int64
	sumMs  int64
	errors int64
}

// NewTransactionAggregator constructs an aggregator that flushes every
// `interval`. The aggregator implements domain.TransactionStore so it can be
// swapped in for the raw EventStore at the bus subscriber boundary.
func NewTransactionAggregator(next domain.TransactionStore, interval time.Duration) *TransactionAggregator {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &TransactionAggregator{
		next:     next,
		interval: interval,
		windows:  make(map[aggKey]*aggWindow),
		now:      func() time.Time { return time.Now().UTC() },
		newID:    newAggID,
	}
}

// IngestTransaction accumulates a single TransactionEvent into the active
// window for its (org, project, name, method) key. The accumulation honours
// Hits and Errors from the input (Sentry parser sets Hits=1).
func (a *TransactionAggregator) IngestTransaction(_ context.Context, t *domain.TransactionEvent) error {
	if t == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k := aggKey{
		OrgID:     string(t.OrgID),
		ProjectID: string(t.ProjectID),
		Name:      t.Name,
		Method:    t.Method,
	}
	w := a.windows[k]
	if w == nil {
		w = &aggWindow{}
		a.windows[k] = w
	}
	hits := t.Hits
	if hits <= 0 {
		hits = 1 // tolerate callers (or tests) that don't populate Hits
	}
	w.hits += hits
	w.sumMs += t.DurationMs
	w.errors += t.Errors
	return nil
}

// ListEndpointStats and RollupTransactionsBefore pass through to the wrapped
// store unchanged. The aggregator only intercepts writes.
func (a *TransactionAggregator) ListEndpointStats(ctx context.Context, q domain.EndpointStatQuery) ([]domain.EndpointStat, error) {
	return a.next.ListEndpointStats(ctx, q)
}

func (a *TransactionAggregator) RollupTransactionsBefore(ctx context.Context, before time.Time) error {
	return a.next.RollupTransactionsBefore(ctx, before)
}

func (a *TransactionAggregator) RollupTransactionsBetween(ctx context.Context, since, before time.Time) error {
	return a.next.RollupTransactionsBetween(ctx, since, before)
}

// Flush emits one row per accumulated key to the wrapped store and resets the
// in-memory map. Safe to call concurrently with IngestTransaction.
func (a *TransactionAggregator) Flush(ctx context.Context) {
	a.mu.Lock()
	snap := a.windows
	a.windows = make(map[aggKey]*aggWindow)
	a.mu.Unlock()

	if len(snap) == 0 {
		return
	}
	snap = foldTail(snap)
	ts := a.now()
	// Grouped by org, not one flat batch. The window spans every tenant that
	// served a request in the interval, and a tenant-scoped write can only
	// carry one org's rows: under Postgres row-level security the WITH CHECK
	// on the others would reject the whole statement. One transaction per
	// tenant per window is still far fewer fsyncs than one per route.
	byOrg := make(map[domain.OrgID][]*domain.TransactionEvent, 4)
	for k, w := range snap {
		org := domain.OrgID(k.OrgID)
		byOrg[org] = append(byOrg[org], &domain.TransactionEvent{
			ID:         a.newID(),
			OrgID:      domain.OrgID(k.OrgID),
			ProjectID:  domain.ProjectID(k.ProjectID),
			Name:       k.Name,
			Method:     k.Method,
			StatusCode: 0, // aggregate row: no single status applies; use Errors instead
			DurationMs: w.sumMs,
			Hits:       w.hits,
			Errors:     w.errors,
			Timestamp:  ts,
		})
	}
	for org, batch := range byOrg {
		if err := a.next.IngestTransactionBatch(tenant.With(ctx, org), batch); err != nil {
			slog.Error("metrics: transaction flush failed, window lost", "org", org, "rows", len(batch), "err", err)
		}
	}
}

// Run blocks until ctx is cancelled, ticking Flush every interval. On cancel
// it performs one final flush against a 5-second detached context so windows
// accumulated since the last tick still reach storage.
func (a *TransactionAggregator) Run(ctx context.Context) {
	t := time.NewTicker(a.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			a.Flush(fctx)
			cancel()
			return
		case <-t.C:
			a.Flush(ctx)
		}
	}
}

// newAggID produces a unique row ID for an aggregate flush. Hex over 12
// random bytes (96 bits) is well below the SQLite TEXT primary-key uniqueness
// concerns at our volumes.
func newAggID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "txa_" + hex.EncodeToString(b[:])
}

func (a *TransactionAggregator) IngestTransactionBatch(ctx context.Context, ts []*domain.TransactionEvent) error {
	return a.next.IngestTransactionBatch(ctx, ts)
}

// foldTail keeps the top maxRoutesPerProject keys by hits for each
// (org, project) and merges everything below into one OtherRouteName key.
// Hits, duration and errors are all preserved — only the per-route breakdown
// of the tail is lost, which is the breakdown the UI would have truncated
// anyway.
func foldTail(snap map[aggKey]*aggWindow) map[aggKey]*aggWindow {
	byProject := map[[2]string][]aggKey{}
	for k := range snap {
		p := [2]string{k.OrgID, k.ProjectID}
		byProject[p] = append(byProject[p], k)
	}
	// Nothing over the cap: hand back the original map untouched.
	over := false
	for _, keys := range byProject {
		if len(keys) > maxRoutesPerProject {
			over = true
			break
		}
	}
	if !over {
		return snap
	}

	out := make(map[aggKey]*aggWindow, len(snap))
	for p, keys := range byProject {
		if len(keys) <= maxRoutesPerProject {
			for _, k := range keys {
				out[k] = snap[k]
			}
			continue
		}
		sort.Slice(keys, func(i, j int) bool {
			if snap[keys[i]].hits != snap[keys[j]].hits {
				return snap[keys[i]].hits > snap[keys[j]].hits
			}
			// Stable tie-break so a flush is deterministic.
			return keys[i].Name < keys[j].Name
		})
		for _, k := range keys[:maxRoutesPerProject] {
			out[k] = snap[k]
		}
		other := &aggWindow{}
		for _, k := range keys[maxRoutesPerProject:] {
			w := snap[k]
			other.hits += w.hits
			other.sumMs += w.sumMs
			other.errors += w.errors
		}
		folded := len(keys) - maxRoutesPerProject
		log.Printf("metrics.TransactionAggregator: project %s exceeded %d routes in one window; folded %d into %q",
			p[1], maxRoutesPerProject, folded, OtherRouteName)
		out[aggKey{OrgID: p[0], ProjectID: p[1], Name: OtherRouteName}] = other
	}
	return out
}
