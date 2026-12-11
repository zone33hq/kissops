// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeStore struct {
	mu    sync.Mutex
	got   []domain.InstanceEvent
	err   error
	calls int
}

func (f *fakeStore) RecordInstanceEvents(_ context.Context, evs []domain.InstanceEvent, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.got = append(f.got, evs...)
	return nil
}

func TestWriterFlushesBatch(t *testing.T) {
	st := &fakeStore{}
	w := NewWriter(st)
	w.Record(domain.InstanceEvent{Level: "ERROR", Msg: "a"})
	w.Record(domain.InstanceEvent{Level: "WARN", Msg: "b"})
	w.Flush(context.Background())
	if len(st.got) != 2 || st.calls != 1 {
		t.Fatalf("store got %d events in %d calls, want 2 in 1", len(st.got), st.calls)
	}
	w.Flush(context.Background())
	if st.calls != 1 {
		t.Fatal("an empty flush must not call the store")
	}
}

// Review focus 2: a full queue drops and counts, never blocks.
func TestWriterDropsWhenFull(t *testing.T) {
	w := NewWriter(&fakeStore{})
	before := Dropped()
	done := make(chan struct{})
	go func() {
		for i := 0; i < QueueSize+10; i++ {
			w.Record(domain.InstanceEvent{Msg: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Record blocked on a full queue")
	}
	if got := Dropped() - before; got != 10 {
		t.Fatalf("dropped %d, want 10", got)
	}
}

// Review focus 1: a failing store is reported and does not stop the writer.
func TestWriterSurvivesStoreFailure(t *testing.T) {
	st := &fakeStore{err: errors.New("database is locked")}
	w := NewWriter(st)
	w.Record(domain.InstanceEvent{Msg: "x"})
	w.Flush(context.Background()) // must not panic or log through slog/log
	st.err = nil
	w.Record(domain.InstanceEvent{Msg: "y"})
	w.Flush(context.Background())
	if len(st.got) != 1 || st.got[0].Msg != "y" {
		t.Fatalf("after recovery got %+v, want just y (the failed batch is dropped, not retried)", st.got)
	}
}

// Fix-round 1, finding 2: a Record() that lands after Run's final flush must
// not be silently enqueued and forgotten — it must be refused and counted as
// a drop, the same as a full queue.
func TestWriterRefusesRecordAfterRunShutsDown(t *testing.T) {
	st := &fakeStore{}
	w := NewWriter(st)
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		w.Run(ctx)
		close(runDone)
	}()
	cancel()
	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after ctx was cancelled")
	}

	before := Dropped()
	w.Record(domain.InstanceEvent{Msg: "late"})
	if got := Dropped() - before; got != 1 {
		t.Fatalf("dropped %d, want 1 (a post-shutdown Record must count as dropped)", got)
	}
	if len(st.got) != 0 {
		t.Fatalf("store got %+v, want nothing: a post-shutdown record must never reach the store", st.got)
	}
}

// reentrantSink's Record logs through a slog.Logger built on NewHandler,
// exactly the shape a future sink (e.g. a self-DSN forwarder) could take.
// That re-enters recordOrBuffer, which is the case final-review Finding 1
// guards against: SetSink must not still be holding preSink.mu when that
// happens. The "reentrant:" prefix stops this from recursing forever — it
// only re-logs once per delivered event, which is enough to exercise the
// lock.
type reentrantSink struct {
	mu  sync.Mutex
	got []domain.InstanceEvent
	log *slog.Logger
}

func (s *reentrantSink) Record(e domain.InstanceEvent) {
	s.mu.Lock()
	s.got = append(s.got, e)
	s.mu.Unlock()
	if !strings.HasPrefix(e.Msg, "reentrant:") {
		s.log.Warn("reentrant: " + e.Msg)
	}
}

func (s *reentrantSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

// Final-review Finding 1: SetSink must not deadlock when a sink's Record
// logs back through the handler while buffered events are being drained
// into it. Before the fix, SetSink held preSink.mu for the whole drain loop
// (installing the sink, then calling s.Record for each buffered event under
// that same lock); a Record that logs through slog re-enters recordOrBuffer,
// which tries to lock preSink.mu from the same goroutine that already holds
// it — a permanent self-deadlock. SetSink is run in a goroutine with a 2s
// timeout so the test fails instead of hanging forever.
func TestSetSinkDoesNotDeadlockWhenSinkRecordsThroughSlog(t *testing.T) {
	resetPreSinkForTest(t)

	l := slog.New(NewHandler(io.Discard, false))
	for i := 0; i < 3; i++ {
		l.Error(fmt.Sprintf("early-%d", i))
	}

	sink := &reentrantSink{log: slog.New(NewHandler(io.Discard, false))}

	done := make(chan struct{})
	go func() {
		SetSink(sink)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SetSink did not return within 2s: holding preSink.mu while a sink's Record logs back through the handler deadlocks")
	}

	if n := sink.count(); n < 3 {
		t.Fatalf("sink got %d records, want at least the 3 buffered ones delivered", n)
	}
}
