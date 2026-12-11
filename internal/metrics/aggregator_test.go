// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// recorderStore is a minimal TransactionStore that captures every flushed
// TransactionEvent. Concurrent-safe so tests can race Add against Flush.
type recorderStore struct {
	mu sync.Mutex
	// rows is every event that reached the store, however it arrived.
	rows []domain.TransactionEvent
	// batches counts IngestTransactionBatch calls and singles counts
	// per-row IngestTransaction calls, so tests can assert a flush is one
	// round trip rather than one transaction per route.
	batches int
	singles int
}

func (r *recorderStore) IngestTransaction(_ context.Context, t *domain.TransactionEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.singles++
	r.rows = append(r.rows, *t)
	return nil
}

func (r *recorderStore) IngestTransactionBatch(_ context.Context, ts []*domain.TransactionEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.batches++
	for _, t := range ts {
		r.rows = append(r.rows, *t)
	}
	return nil
}

func (r *recorderStore) counts() (batches, singles int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.batches, r.singles
}
func (r *recorderStore) ListEndpointStats(context.Context, domain.EndpointStatQuery) ([]domain.EndpointStat, error) {
	return nil, nil
}
func (r *recorderStore) RollupTransactionsBefore(context.Context, time.Time) error { return nil }

func (r *recorderStore) snapshot() []domain.TransactionEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.TransactionEvent, len(r.rows))
	copy(out, r.rows)
	return out
}

func mkEvt(name, method string, status int, dur int64) *domain.TransactionEvent {
	var errs int64
	if status >= 400 {
		errs = 1
	}
	return &domain.TransactionEvent{
		OrgID: "org_1", ProjectID: "p_1",
		Name: name, Method: method,
		StatusCode: status, DurationMs: dur,
		Hits: 1, Errors: errs,
	}
}

func newAgg(sink domain.TransactionStore) *TransactionAggregator {
	a := NewTransactionAggregator(sink, 30*time.Second)
	// Pin time and IDs for deterministic assertions.
	fixed := time.Date(2026, 5, 15, 16, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return fixed }
	var counter int
	a.newID = func() string {
		counter++
		return "id-" + string(rune('a'+counter-1))
	}
	return a
}

// One key, mixed statuses, one window → exactly one row with summed hits /
// duration / errors.
func TestAggregator_SingleKey_SumsHitsDurationErrors(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	ctx := context.Background()

	events := []*domain.TransactionEvent{
		mkEvt("GET /products/", "GET", 200, 40),
		mkEvt("GET /products/", "GET", 200, 60),
		mkEvt("GET /products/", "GET", 500, 100),
	}
	for _, e := range events {
		if err := a.IngestTransaction(ctx, e); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}

	a.Flush(ctx)
	rows := sink.snapshot()
	if len(rows) != 1 {
		t.Fatalf("want 1 flushed row, got %d", len(rows))
	}
	got := rows[0]
	if got.Hits != 3 {
		t.Errorf("Hits = %d, want 3", got.Hits)
	}
	if got.DurationMs != 200 {
		t.Errorf("DurationMs = %d, want 200 (sum of 40+60+100)", got.DurationMs)
	}
	if got.Errors != 1 {
		t.Errorf("Errors = %d, want 1", got.Errors)
	}
	if got.Name != "GET /products/" || got.Method != "GET" {
		t.Errorf("key fields lost: name=%q method=%q", got.Name, got.Method)
	}
	if got.StatusCode != 0 {
		t.Errorf("StatusCode = %d on aggregate row, want 0", got.StatusCode)
	}
}

// Two distinct keys → two rows, one per key.
func TestAggregator_MultipleKeys_OneRowEach(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	ctx := context.Background()

	_ = a.IngestTransaction(ctx, mkEvt("GET /a/", "GET", 200, 10))
	_ = a.IngestTransaction(ctx, mkEvt("GET /a/", "GET", 200, 20))
	_ = a.IngestTransaction(ctx, mkEvt("POST /b/", "POST", 201, 50))

	a.Flush(ctx)
	rows := sink.snapshot()
	if len(rows) != 2 {
		t.Fatalf("want 2 flushed rows, got %d: %+v", len(rows), rows)
	}

	byKey := map[string]domain.TransactionEvent{}
	for _, r := range rows {
		byKey[r.Method+" "+r.Name] = r
	}
	if a := byKey["GET GET /a/"]; a.Hits != 2 || a.DurationMs != 30 {
		t.Errorf("/a/ row wrong: %+v", a)
	}
	if b := byKey["POST POST /b/"]; b.Hits != 1 || b.DurationMs != 50 {
		t.Errorf("/b/ row wrong: %+v", b)
	}
}

// Empty windows must not flush a row (avoids writing zeroes after idle).
func TestAggregator_EmptyFlush_NoRows(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	a.Flush(context.Background())
	if rows := sink.snapshot(); len(rows) != 0 {
		t.Fatalf("empty flush wrote %d rows: %+v", len(rows), rows)
	}
}

// Two flushes back-to-back: window resets after each flush so the second
// flush is empty (no carry-over).
func TestAggregator_WindowResetsAfterFlush(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	ctx := context.Background()

	_ = a.IngestTransaction(ctx, mkEvt("GET /x/", "GET", 200, 10))
	a.Flush(ctx)
	a.Flush(ctx)

	if rows := sink.snapshot(); len(rows) != 1 {
		t.Fatalf("expected 1 row after two flushes, got %d", len(rows))
	}
}

// Run() must perform a final flush when its context is cancelled, so events
// ingested since the last tick aren't dropped on graceful shutdown.
func TestAggregator_Run_FinalFlushOnCancel(t *testing.T) {
	sink := &recorderStore{}
	a := NewTransactionAggregator(sink, 10*time.Second) // long interval; only ctx-cancel fires the flush
	fixed := time.Date(2026, 5, 15, 16, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return fixed }
	a.newID = func() string { return "id-final" }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()

	_ = a.IngestTransaction(ctx, mkEvt("GET /shutdown/", "GET", 200, 42))
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s of cancel")
	}

	rows := sink.snapshot()
	if len(rows) != 1 {
		t.Fatalf("expected 1 row from final flush, got %d", len(rows))
	}
	if rows[0].Hits != 1 || rows[0].DurationMs != 42 || rows[0].Name != "GET /shutdown/" {
		t.Errorf("final-flush row wrong: %+v", rows[0])
	}
}

// Hits=0 input is treated as Hits=1 — guards against zero-value structs.
func TestAggregator_ZeroHitsTreatedAsOne(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	ctx := context.Background()

	evt := mkEvt("GET /y/", "GET", 200, 7)
	evt.Hits = 0 // explicit zero
	_ = a.IngestTransaction(ctx, evt)
	a.Flush(ctx)

	rows := sink.snapshot()
	if len(rows) != 1 || rows[0].Hits != 1 {
		t.Fatalf("want 1 row with Hits=1, got %+v", rows)
	}
}

func (f *recorderStore) RollupTransactionsBetween(context.Context, time.Time, time.Time) error {
	return nil
}

// TestAggregator_FlushUsesOneBatch pins that a flush is a single round trip.
// One implicit transaction per key means one fsync per route on a connection
// pool of one (db.go pins SetMaxOpenConns(1)), which starves every reader.
func TestAggregator_FlushUsesOneBatch(t *testing.T) {
	r := &recorderStore{}
	a := NewTransactionAggregator(r, time.Minute)
	ctx := context.Background()
	for _, name := range []string{"/a", "/b", "/c"} {
		if err := a.IngestTransaction(ctx, mkEvt(name, "GET", 200, 10)); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}

	a.Flush(ctx)

	batches, singles := r.counts()
	if batches != 1 {
		t.Fatalf("batches = %d, want 1", batches)
	}
	if singles != 0 {
		t.Fatalf("singles = %d, want 0 (flush must not use per-row inserts)", singles)
	}
	if got := len(r.snapshot()); got != 3 {
		t.Fatalf("rows = %d, want 3", got)
	}
}

// TestAggregator_CapsCardinality pins the defence against an unbounded URL
// space. Row volume is driven by distinct routes, not request volume, and
// nothing capped routes: the live test VM already shows the leak, with
// "/.git/config" (1 hit, a bot scan) recorded as a permanent route. On a
// public site scanner traffic is thousands of distinct 404 paths per day,
// each becoming a row every window AND a permanent hourly rollup row.
func TestAggregator_CapsCardinality(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	ctx := context.Background()

	// 5 "real" routes with real traffic, plus 500 one-hit scanner paths.
	for i := 0; i < 5; i++ {
		for h := 0; h < 100; h++ {
			_ = a.IngestTransaction(ctx, mkEvt(fmt.Sprintf("/real/%d", i), "GET", 200, 10))
		}
	}
	for i := 0; i < 500; i++ {
		_ = a.IngestTransaction(ctx, mkEvt(fmt.Sprintf("/scan/%d", i), "GET", 200, 1))
	}

	a.Flush(ctx)
	rows := sink.snapshot()

	if len(rows) > maxRoutesPerProject+1 {
		t.Fatalf("flushed %d rows, want <= %d", len(rows), maxRoutesPerProject+1)
	}
	var others, total int64
	for _, e := range rows {
		if e.Name == OtherRouteName {
			others++
		}
		total += e.Hits
	}
	if others != 1 {
		t.Fatalf("want exactly one %s row, got %d", OtherRouteName, others)
	}
	// Nothing may be lost: 5*100 real hits + 500 scan hits.
	if total != 1000 {
		t.Fatalf("total hits = %d, want 1000 (folding must not drop traffic)", total)
	}
	// The real routes must be the ones that survive individually.
	for i := 0; i < 5; i++ {
		want := fmt.Sprintf("/real/%d", i)
		found := false
		for _, e := range rows {
			if e.Name == want {
				found = true
			}
		}
		if !found {
			t.Errorf("high-traffic route %s was folded away", want)
		}
	}
}

// TestAggregator_UnderCapKeepsEveryRoute guards that the common case — a
// normal app well under the cap — is untouched by the folding logic.
func TestAggregator_UnderCapKeepsEveryRoute(t *testing.T) {
	sink := &recorderStore{}
	a := newAgg(sink)
	ctx := context.Background()

	for i := 0; i < 10; i++ {
		_ = a.IngestTransaction(ctx, mkEvt(fmt.Sprintf("/r/%d", i), "GET", 200, 5))
	}
	a.Flush(ctx)

	rows := sink.snapshot()
	if len(rows) != 10 {
		t.Fatalf("rows = %d, want 10", len(rows))
	}
	for _, e := range rows {
		if e.Name == OtherRouteName {
			t.Fatalf("under the cap nothing should be folded, got %s", OtherRouteName)
		}
	}
}
