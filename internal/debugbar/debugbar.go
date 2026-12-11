// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package debugbar captures per-request SQL activity for the developer debug
// bar. It is enabled only when KISSOPS_DEBUG_BAR is set.
//
// This package deliberately knows nothing about SQLite or database/sql. The
// instrumented driver in internal/storage/sqlstore imports this package to fetch
// the request's Recorder off the context, never the other way around.
package debugbar

import (
	"context"
	"sync"
	"time"
)

// DefaultMaxQueriesPerCapture bounds one request's captured statements. A
// runaway loop must not let a diagnostic tool exhaust memory (spec §5.2).
const DefaultMaxQueriesPerCapture = 500

// Query is one captured statement. Bind arguments are deliberately absent
// (spec D7): they would put real org data into the buffer.
type Query struct {
	SQL    string
	Norm   string // Normalize(SQL); the grouping key
	Dur    time.Duration
	Rows   int // rows scanned; -1 for Exec, where the concept does not apply
	Err    string
	Offset time.Duration // from request start to this statement's start
	Caller string        // "endpoint_store.go:88"
}

// Capture is one finished request.
type Capture struct {
	ID      string // assigned by Ring.Push
	At      time.Time
	Method  string
	Route   string // ServeMux pattern; "" when nothing matched
	Path    string
	Status  int
	Total   time.Duration
	Queries []Query
	Dropped int
}

// Recorder accumulates one request's statements. Safe for concurrent use: a
// handler may fan out queries across goroutines.
type Recorder struct {
	mu      sync.Mutex
	start   time.Time
	maxQ    int
	route   string
	queries []Query
	dropped int
}

// NewRecorder returns a recorder holding at most maxQueries statements.
// maxQueries <= 0 means DefaultMaxQueriesPerCapture.
func NewRecorder(maxQueries int) *Recorder {
	if maxQueries <= 0 {
		maxQueries = DefaultMaxQueriesPerCapture
	}
	return &Recorder{start: time.Now(), maxQ: maxQueries}
}

// Add records one statement. It is nil-safe and never panics: it sits directly
// in the query path, and a debug tool that can fail a real query is worse than
// no debug tool.
func (r *Recorder) Add(q Query) {
	if r == nil {
		return
	}
	defer func() { _ = recover() }()

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.queries) >= r.maxQ {
		r.dropped++
		return
	}
	// Normalize runs a regexp; deferring it until after the cap check means a
	// runaway loop that blows through maxQ pays for it once per kept
	// statement, not once per dropped one.
	q.Norm = Normalize(q.SQL)
	// Offset is where the statement *started*: elapsed-at-record minus how
	// long it ran. That is what makes the detail page read as a waterfall.
	if off := time.Since(r.start) - q.Dur; off > 0 {
		q.Offset = off
	}
	r.queries = append(r.queries, q)
}

// SetRoute records the matched ServeMux pattern. Called once per mux level by
// TagRoute; the innermost (most specific) call wins because it runs last. An
// empty pattern is ignored so an unmatched outer lookup cannot clobber a
// pattern an inner one already resolved (spec §4.2).
func (r *Recorder) SetRoute(pattern string) {
	if r == nil || pattern == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.route = pattern
}

// Finish seals the recorder into a Capture. ID is left empty for Ring.Push.
func (r *Recorder) Finish(method, path string, status int) *Capture {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &Capture{
		At:      r.start,
		Method:  method,
		Route:   r.route,
		Path:    path,
		Status:  status,
		Total:   time.Since(r.start),
		Queries: r.queries,
		Dropped: r.dropped,
	}
}

type ctxKey struct{}

// WithRecorder attaches r to ctx. The value is a pointer, which is what lets
// inner middleware (TagRoute) mutate state the outer Capture middleware holds
// a reference to.
func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	return context.WithValue(ctx, ctxKey{}, r)
}

// RecorderFrom returns the request's recorder, or nil when capture is off or
// the caller is a background worker. Callers must tolerate nil.
func RecorderFrom(ctx context.Context) *Recorder {
	r, _ := ctx.Value(ctxKey{}).(*Recorder)
	return r
}
