// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// mkTxEvent builds a single-request TransactionEvent (Hits=1) for tests.
// Errors is auto-derived from status so the test's mental model
// ("two requests, one of which is a 500") still maps cleanly to
// SUM(hits) / SUM(errors) in the new schema.
func mkTxEvent(id, name string, status int, dur int64, ts time.Time) *domain.TransactionEvent {
	var errs int64
	if status >= 400 {
		errs = 1
	}
	return &domain.TransactionEvent{
		ID:         id,
		OrgID:      "org_1",
		ProjectID:  "p_1",
		Name:       name,
		Method:     "GET",
		StatusCode: status,
		DurationMs: dur,
		Hits:       1,
		Errors:     errs,
		Timestamp:  ts,
	}
}

func TestTransactions_IngestRollupAndStats(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	// Hour-aligned: the prev window is served from hourly buckets, so an
	// unaligned `now` made this test pass before :30 past the hour and fail
	// after it.
	now := time.Now().UTC().Truncate(time.Hour)

	// Current window (last 24h): two hits, one 200 @ 100ms, one 500 @ 300ms.
	// Prev window (~7d ago): one hit, 200 @ 200ms.
	rows := []*domain.TransactionEvent{
		mkTxEvent("t1", "GET /users/:id", 200, 100, now.Add(-1*time.Hour)),
		mkTxEvent("t2", "GET /users/:id", 500, 300, now.Add(-2*time.Hour)),
		mkTxEvent("t3", "GET /users/:id", 200, 200, now.Add(-7*24*time.Hour-30*time.Minute)),
	}
	for _, e := range rows {
		if err := es.IngestTransaction(ctx, e); err != nil {
			t.Fatalf("ingest %s: %v", e.ID, err)
		}
	}

	// Roll up all closed hours into transaction_rollup_hourly so the prev-window
	// query has data to read.
	if err := es.RollupTransactionsBefore(ctx, now); err != nil {
		t.Fatalf("rollup: %v", err)
	}

	prevEnd := now.Add(-7 * 24 * time.Hour)
	q := domain.EndpointStatQuery{
		OrgID:       "org_1",
		ProjectID:   "p_1",
		WindowStart: now.Add(-24 * time.Hour),
		WindowEnd:   now,
		PrevStart:   prevEnd.Add(-24 * time.Hour),
		PrevEnd:     prevEnd,
		SortBy:      "hits",
		SortDesc:    true,
		Limit:       50,
	}
	out, err := es.ListEndpointStats(ctx, q)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 endpoint row, got %d: %+v", len(out), out)
	}
	got := out[0]
	if got.Name != "GET /users/:id" || got.Method != "GET" {
		t.Fatalf("unexpected route: %+v", got)
	}
	if got.Hits != 2 {
		t.Fatalf("hits = %d, want 2", got.Hits)
	}
	if got.AvgMs != 200 {
		t.Fatalf("avg_ms = %v, want 200", got.AvgMs)
	}
	if got.ErrorRate != 0.5 {
		t.Fatalf("error_rate = %v, want 0.5", got.ErrorRate)
	}
	if !got.HasPrev || got.PrevAvgMs != 200 {
		t.Fatalf("expected prev window from rollup, got: %+v", got)
	}

	// Idempotency: second rollup must not change anything.
	if err := es.RollupTransactionsBefore(ctx, now); err != nil {
		t.Fatalf("rollup 2nd: %v", err)
	}
	out2, err := es.ListEndpointStats(ctx, q)
	if err != nil {
		t.Fatalf("list 2nd: %v", err)
	}
	if !reflect.DeepEqual(out, out2) {
		t.Fatalf("rollup not idempotent:\n  before=%+v\n  after =%+v", out, out2)
	}
}

// TestTransactions_AggregateRow_WindowSum verifies that a single
// aggregator-emitted row (Hits=N, DurationMs=window-sum, Errors=K) is read
// back by ListEndpointStats with the right weighted-avg + error-rate math —
// the same numbers we'd see if each of the N requests had been written
// individually.
func TestTransactions_AggregateRow_WindowSum(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// One row representing 10 requests with total 420ms (avg 42ms) and 3 errors.
	agg := &domain.TransactionEvent{
		ID:         "agg1",
		OrgID:      "org_1",
		ProjectID:  "p_1",
		Name:       "GET /products/",
		Method:     "GET",
		StatusCode: 0, // aggregate — no single status applies
		DurationMs: 420,
		Hits:       10,
		Errors:     3,
		Timestamp:  now.Add(-30 * time.Second),
	}
	if err := es.IngestTransaction(ctx, agg); err != nil {
		t.Fatalf("ingest aggregate: %v", err)
	}

	q := domain.EndpointStatQuery{
		OrgID: "org_1", ProjectID: "p_1",
		WindowStart: now.Add(-24 * time.Hour), WindowEnd: now,
		PrevStart: now.Add(-8 * 24 * time.Hour),
		PrevEnd:   now.Add(-7 * 24 * time.Hour),
		SortBy:    "hits", SortDesc: true, Limit: 50,
	}
	out, err := es.ListEndpointStats(ctx, q)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 row, got %d: %+v", len(out), out)
	}
	got := out[0]
	if got.Hits != 10 {
		t.Errorf("Hits = %d, want 10 (read from SUM(hits), not COUNT)", got.Hits)
	}
	if got.AvgMs != 42 {
		t.Errorf("AvgMs = %v, want 42 (= 420 / 10)", got.AvgMs)
	}
	if got.ErrorRate != 0.3 {
		t.Errorf("ErrorRate = %v, want 0.3 (= 3 / 10)", got.ErrorRate)
	}
}

// TestTransactions_MixedSingleAndAggregateRows confirms the new SUM-based
// query handles a mix of legacy single-request rows (Hits=1) and aggregator
// rows (Hits=N) correctly — required while we migrate live data without a
// flag flip.
func TestTransactions_MixedSingleAndAggregateRows(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// Two single-request rows (legacy shape) — 200 @ 50ms and 500 @ 200ms.
	rows := []*domain.TransactionEvent{
		mkTxEvent("s1", "GET /a/", 200, 50, now.Add(-1*time.Hour)),
		mkTxEvent("s2", "GET /a/", 500, 200, now.Add(-2*time.Hour)),
	}
	for _, e := range rows {
		if err := es.IngestTransaction(ctx, e); err != nil {
			t.Fatalf("ingest %s: %v", e.ID, err)
		}
	}
	// Plus one aggregator row representing 5 requests with 250ms total and 1 error.
	agg := &domain.TransactionEvent{
		ID:         "a1",
		OrgID:      "org_1",
		ProjectID:  "p_1",
		Name:       "GET /a/",
		Method:     "GET",
		StatusCode: 0,
		DurationMs: 250,
		Hits:       5,
		Errors:     1,
		Timestamp:  now.Add(-30 * time.Minute),
	}
	if err := es.IngestTransaction(ctx, agg); err != nil {
		t.Fatalf("ingest agg: %v", err)
	}

	q := domain.EndpointStatQuery{
		OrgID: "org_1", ProjectID: "p_1",
		WindowStart: now.Add(-24 * time.Hour), WindowEnd: now,
		PrevStart: now.Add(-8 * 24 * time.Hour),
		PrevEnd:   now.Add(-7 * 24 * time.Hour),
		SortBy:    "hits", SortDesc: true, Limit: 50,
	}
	out, err := es.ListEndpointStats(ctx, q)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 row, got %d", len(out))
	}
	g := out[0]
	// Hits = 1 + 1 + 5 = 7
	if g.Hits != 7 {
		t.Errorf("Hits = %d, want 7", g.Hits)
	}
	// avg = (50+200+250) / 7 = 500/7 ≈ 71.428…
	if g.AvgMs < 71 || g.AvgMs > 72 {
		t.Errorf("AvgMs = %v, want ≈ 71.428", g.AvgMs)
	}
	// errors = 0 + 1 + 1 = 2; rate = 2/7 ≈ 0.2857…
	if g.ErrorRate < 0.28 || g.ErrorRate > 0.29 {
		t.Errorf("ErrorRate = %v, want ≈ 0.2857", g.ErrorRate)
	}
}

func TestTransactions_NoPrevData(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := es.IngestTransaction(ctx, mkTxEvent("t1", "GET /x", 200, 50, now.Add(-30*time.Minute))); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	q := domain.EndpointStatQuery{
		OrgID: "org_1", ProjectID: "p_1",
		WindowStart: now.Add(-24 * time.Hour), WindowEnd: now,
		PrevStart: now.Add(-8 * 24 * time.Hour),
		PrevEnd:   now.Add(-7 * 24 * time.Hour),
		SortBy:    "hits", SortDesc: true, Limit: 50,
	}
	out, err := es.ListEndpointStats(ctx, q)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(out) != 1 || out[0].HasPrev {
		t.Fatalf("expected one row with HasPrev=false, got %+v", out)
	}
	if out[0].PrevAvgMs != 0 {
		t.Fatalf("PrevAvgMs should be 0 when no prev data, got %v", out[0].PrevAvgMs)
	}
}

// TestListEndpointStats_PrevWindowKeepsPartialHour pins the semantics that
// broke silently: a prev window whose end is not hour-aligned must not drop
// the events in its final partial hour.
func TestListEndpointStats_PrevWindowKeepsPartialHour(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	// :40 past the hour — the case that used to lose data.
	now := time.Now().UTC().Truncate(time.Hour).Add(40 * time.Minute)

	if err := es.IngestTransaction(ctx, mkTxEvent("c1", "GET /x", 200, 100, now.Add(-1*time.Hour))); err != nil {
		t.Fatalf("ingest cur: %v", err)
	}
	// 10 minutes before the prev-window end => inside the final partial hour.
	prevEnd := now.Add(-7 * 24 * time.Hour)
	if err := es.IngestTransaction(ctx, mkTxEvent("p1", "GET /x", 200, 200, prevEnd.Add(-10*time.Minute))); err != nil {
		t.Fatalf("ingest prev: %v", err)
	}
	if err := es.RollupTransactionsBefore(ctx, now); err != nil {
		t.Fatalf("rollup: %v", err)
	}

	out, err := es.ListEndpointStats(ctx, domain.EndpointStatQuery{
		OrgID: "org_1", ProjectID: "p_1",
		WindowStart: now.Add(-24 * time.Hour), WindowEnd: now,
		PrevStart: prevEnd.Add(-24 * time.Hour), PrevEnd: prevEnd,
		SortBy: "hits", SortDesc: true, Limit: 50,
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 row, got %d: %+v", len(out), out)
	}
	if !out[0].HasPrev || out[0].PrevAvgMs != 200 {
		t.Fatalf("prev window dropped its partial hour: %+v", out[0])
	}
}

// TestRollupTransactionsBetween_OnlyTouchesTheRange proves the rollup no
// longer re-reads history. Rows outside [since, before) must be left alone —
// on the test VM the unbounded version scanned all 1.25M raw rows on every
// prune tick, 48.7s and growing ~1s/day.
func TestRollupTransactionsBetween_OnlyTouchesTheRange(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Hour)

	old := mkTxEvent("old", "GET /x", 200, 100, now.Add(-48*time.Hour))
	recent := mkTxEvent("recent", "GET /x", 200, 300, now.Add(-30*time.Minute))
	for _, e := range []*domain.TransactionEvent{old, recent} {
		if err := es.IngestTransaction(ctx, e); err != nil {
			t.Fatalf("ingest %s: %v", e.ID, err)
		}
	}

	// Only the last 2 hours.
	if err := es.RollupTransactionsBetween(ctx, now.Add(-2*time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("rollup between: %v", err)
	}

	var n int
	if err := es.db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM transaction_rollup_hourly`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("rollup rows = %d, want 1 (only the in-range hour)", n)
	}
}
