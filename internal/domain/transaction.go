// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"time"
)

// TransactionEvent is one row's worth of endpoint-perf data, either a single
// request as parsed from a Sentry `transaction` envelope item or a window
// aggregate emitted by metrics.TransactionAggregator.
//
// For single requests: Hits=1, Errors=(StatusCode>=400 ? 1 : 0), DurationMs is
// the request's duration. For aggregator-emitted rows: Hits=N, Errors=K, and
// DurationMs is the SUM of all N requests' durations in the flush window. The
// avg-per-request is always SUM(DurationMs) / SUM(Hits) when querying.
type TransactionEvent struct {
	ID         string
	OrgID      OrgID
	ProjectID  ProjectID
	Name       string // Sentry `transaction` field, e.g. "GET /api/users/:id"
	Method     string // optional, from request.method
	StatusCode int    // 0 on aggregate rows or when SDK omits contexts.response.status_code
	DurationMs int64  // single-request: the duration; aggregate: SUM over the flush window
	Hits       int64  // 1 on single-request rows; N on aggregate rows
	Errors     int64  // 1 if StatusCode>=400 on single-request rows; K on aggregate rows
	Timestamp  time.Time
}

// EndpointStat is one row of the Endpoints page table.
type EndpointStat struct {
	Name      string
	Method    string
	Hits      int64
	AvgMs     float64
	ErrorRate float64 // 0.0..1.0
	PrevAvgMs float64 // avg over [now-8d, now-7d]; 0 if no data
	HasPrev   bool
}

// DeltaState is the four-way classification for a week-over-week comparison
// cell. It exists so the UI never renders a literal "0.0%" or empty "—" when
// the underlying reason is "we don't have a baseline yet" — that bug class
// makes the whole regression-detection feature read as broken on a fresh
// project. Handlers must always pick one of these states; templates render
// off the state, not off a raw "0% means nothing happened" assumption.
type DeltaState string

const (
	// DeltaBaselining: the project (or host) is younger than the comparison
	// window, so no baseline exists yet. Cell renders as "baselining N/7d".
	DeltaBaselining DeltaState = "baselining"
	// DeltaNoBaseline: window age is fine, but the specific row had 0 hits in
	// the comparison window. Cell renders as a dim "—" with a tooltip.
	DeltaNoBaseline DeltaState = "no_baseline"
	// DeltaStable: |Δ| < 10%. Cell renders the actual signed percent in dim
	// slate ("noise floor — not interesting").
	DeltaStable DeltaState = "stable"
	// DeltaUp: Δ ≥ +10%. Cell renders in rose ("slower / hotter — bad").
	DeltaUp DeltaState = "up"
	// DeltaDown: Δ ≤ -10%. Cell renders in emerald ("faster / cooler — good").
	DeltaDown DeltaState = "down"
)

// EndpointStatQuery describes the two time windows the page renders.
// The current window is read from transaction_events; the prev window is read
// from transaction_rollup_hourly.
type EndpointStatQuery struct {
	OrgID       OrgID
	ProjectID   ProjectID
	WindowStart time.Time
	WindowEnd   time.Time
	PrevStart   time.Time
	PrevEnd     time.Time
	SortBy      string // "hits" | "avg_ms" | "error_rate" | "delta_pct"
	SortDesc    bool
	Limit       int // default 200 when zero
}

type TransactionStore interface {
	IngestTransaction(ctx context.Context, t *TransactionEvent) error
	// IngestTransactionBatch inserts many aggregate rows in one transaction,
	// so a flush costs one fsync rather than one per route.
	IngestTransactionBatch(ctx context.Context, ts []*TransactionEvent) error
	ListEndpointStats(ctx context.Context, q EndpointStatQuery) ([]EndpointStat, error)
	// RollupTransactionsBefore aggregates raw transaction_events with ts < before
	// into transaction_rollup_hourly (idempotent UPSERT). Called by the pruner
	// BEFORE deleting raw rows so no data is lost.
	RollupTransactionsBefore(ctx context.Context, before time.Time) error
	// RollupTransactionsBetween aggregates raw rows with ts in [since, before)
	// into transaction_rollup_hourly (idempotent UPSERT). A zero `since` means
	// "from the beginning"; prefer a bounded range so the job stays O(window)
	// instead of O(table).
	RollupTransactionsBetween(ctx context.Context, since, before time.Time) error
}
