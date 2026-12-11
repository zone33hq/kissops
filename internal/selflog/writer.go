// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package selflog is the server's own logger: one slog handler that writes
// stderr, counts call sites for the support bundle, and hands warnings and
// errors to the instance error log.
//
// Nothing in this package may log through log or slog: a failure to record a
// log line would come straight back here and recurse. Writer failures go to
// stderr with fmt.Fprintf, which is the one place that is safe.
package selflog

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

const (
	// FlushInterval is how often queued records reach the database (I8).
	FlushInterval = 5 * time.Second
	// QueueSize bounds the queue; past it, records are dropped and counted.
	QueueSize = 1000
	// flushTimeout bounds one flush, so a stuck database cannot hold the
	// writer goroutine forever.
	flushTimeout = 10 * time.Second
	// preSinkBufCap bounds the pre-sink buffer (below): past it, records
	// logged before a sink exists are dropped and counted, the same as a
	// full writer queue.
	preSinkBufCap = 100
)

// Store is what the writer persists to (sqlstore.MetaStore in production).
type Store interface {
	RecordInstanceEvents(ctx context.Context, evs []domain.InstanceEvent, now time.Time) error
}

// Sink receives warnings and errors from the handler. Record must not block.
type Sink interface {
	Record(domain.InstanceEvent)
}

var dropped atomic.Int64

// preSink guards the process-wide sink together with the bounded buffer that
// holds records logged before one is installed. Both live behind the same
// lock so installing a sink and draining the buffer into it is one atomic
// step: a record can never land in the buffer after a sink already drained
// it (the race a separate atomic-pointer-plus-mutex design would have), and
// it can never be delivered twice.
var preSink struct {
	mu  sync.Mutex
	s   Sink
	buf []domain.InstanceEvent
}

// SetSink installs the process-wide sink; nil clears it.
//
// Until a sink is installed (startup, CLI modes) warnings and errors are
// held in a small bounded buffer instead of being lost: installing a sink
// drains that buffer into it, in order. Only once the buffer itself
// overflows (preSinkBufCap) do further pre-sink records count as dropped.
// SetSink(nil) never re-buffers anything already delivered; records logged
// after it buffers again, bounded the same way.
func SetSink(s Sink) {
	preSink.mu.Lock()
	preSink.s = s
	if s == nil {
		preSink.mu.Unlock()
		return
	}
	buf := preSink.buf
	preSink.buf = nil
	preSink.mu.Unlock()
	// Delivered outside the lock: a Sink.Record that itself logs through
	// slog (e.g. a future self-DSN forwarder) re-enters recordOrBuffer,
	// which takes this same lock, so it must never still be held here. One
	// consequence: a record logged concurrently, after the unlock above but
	// before this loop reaches it, goes straight to s via recordOrBuffer and
	// so may reach the sink before some of these already-buffered events do.
	for _, e := range buf {
		s.Record(e)
	}
}

// Dropped is how many warnings and errors never reached the instance error
// log since start: the pre-sink buffer overflowed before a sink was
// installed, the writer's queue was full, a batch flush failed once it
// reached the store, or the writer had already shut down. Shown on the
// Instance page.
func Dropped() int64 { return dropped.Load() }

// recordOrBuffer is called by Handler.forward for every Warn/Error record.
// It hands e straight to the sink when one is installed, or buffers it
// (bounded) when none is — never blocking either way, and never logging
// through log/slog itself (this package's one rule).
func recordOrBuffer(e domain.InstanceEvent) {
	preSink.mu.Lock()
	s := preSink.s
	if s == nil {
		if len(preSink.buf) >= preSinkBufCap {
			preSink.mu.Unlock()
			dropped.Add(1)
			return
		}
		preSink.buf = append(preSink.buf, e)
		preSink.mu.Unlock()
		return
	}
	preSink.mu.Unlock()
	s.Record(e)
}

// Writer batches records into the store.
type Writer struct {
	store  Store
	queue  chan domain.InstanceEvent
	now    func() time.Time
	closed atomic.Bool // set by Run before its final Flush; Record then refuses
}

// NewWriter returns a writer with an empty queue.
func NewWriter(store Store) *Writer {
	return &Writer{store: store, queue: make(chan domain.InstanceEvent, QueueSize), now: time.Now}
}

// Record queues e without blocking; a full queue, or a writer whose Run has
// already shut down, drops it and counts the drop instead.
func (w *Writer) Record(e domain.InstanceEvent) {
	if w.closed.Load() {
		dropped.Add(1)
		return
	}
	select {
	case w.queue <- e:
	default:
		dropped.Add(1)
	}
}

// Run flushes every FlushInterval until ctx ends, then flushes once more.
// closed is set before that final flush, not after: a Record arriving
// concurrently with shutdown must see the writer as closed and be counted as
// a drop rather than be enqueued into a queue nothing will ever flush again.
func (w *Writer) Run(ctx context.Context) {
	t := time.NewTicker(FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			w.Flush(context.Background())
		case <-ctx.Done():
			w.closed.Store(true)
			w.Flush(context.Background())
			return
		}
	}
}

// Flush drains the queue into one store call. A failed batch is reported on
// stderr and dropped (counted), not retried: the log is diagnostic, and a
// retry loop against a sick database is the last thing it should add.
func (w *Writer) Flush(ctx context.Context) {
	var batch []domain.InstanceEvent
	for {
		select {
		case e := <-w.queue:
			batch = append(batch, e)
			continue
		default:
		}
		break
	}
	if len(batch) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, flushTimeout)
	defer cancel()
	if err := w.store.RecordInstanceEvents(ctx, batch, w.now()); err != nil {
		dropped.Add(int64(len(batch)))
		fmt.Fprintf(os.Stderr, "selflog: could not record %d instance events: %v\n", len(batch), err)
	}
}
