// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfreport

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type receiver struct {
	mu     sync.Mutex
	bodies []string
	auth   []string
}

func newReceiver(t *testing.T, status int, delay time.Duration) (*receiver, string) {
	rc := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			time.Sleep(delay)
		}
		b, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.bodies = append(rc.bodies, string(b))
		rc.auth = append(rc.auth, r.Header.Get("X-Sentry-Auth"))
		rc.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return rc, strings.Replace(srv.URL, "http://", "http://key123@", 1) + "/9"
}

func run(t *testing.T, f *Forwarder) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 3s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestForwarderPostsWithAuth(t *testing.T) {
	rc, dsn := newReceiver(t, http.StatusOK, 0)
	f, err := New(dsn, Options{Release: "x"})
	if err != nil {
		t.Fatal(err)
	}
	run(t, f)
	f.Report(record(t, slog.LevelError, "a failed"))
	waitFor(t, func() bool { s, _ := f.Stats(); return s == 1 })
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if !strings.Contains(rc.auth[0], "sentry_key=key123") {
		t.Fatalf("auth header = %q", rc.auth[0])
	}
	if !strings.Contains(rc.bodies[0], `"a failed"`) {
		t.Fatalf("body = %s", rc.bodies[0])
	}
}

// Review focus 1: one event per call site per minute.
func TestForwarderRateLimitsPerSite(t *testing.T) {
	_, dsn := newReceiver(t, http.StatusOK, 0)
	f, _ := New(dsn, Options{})
	var now atomic.Int64
	now.Store(time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC).UnixNano())
	f.now = func() time.Time { return time.Unix(0, now.Load()) }
	run(t, f)
	for i := 0; i < 10; i++ {
		f.Report(record(t, slog.LevelError, "loop failed")) // same site every time
	}
	waitFor(t, func() bool { s, _ := f.Stats(); return s == 1 })
	time.Sleep(50 * time.Millisecond)
	if s, _ := f.Stats(); s != 1 {
		t.Fatalf("sent %d, want 1 within the minute", s)
	}
	now.Add(int64(PerSiteInterval + time.Second))
	f.Report(record(t, slog.LevelError, "loop failed"))
	waitFor(t, func() bool { s, _ := f.Stats(); return s == 2 })
}

// Review focus 2: a failing or slow receiver costs nothing but a counted drop.
func TestForwarderDropsOnFailureAndTimeout(t *testing.T) {
	_, dsn500 := newReceiver(t, http.StatusInternalServerError, 0)
	f, _ := New(dsn500, Options{})
	run(t, f)
	f.Report(record(t, slog.LevelError, "x"))
	waitFor(t, func() bool { _, d := f.Stats(); return d == 1 })

	_, dsnSlow := newReceiver(t, http.StatusOK, SendTimeout+2*time.Second)
	g, _ := New(dsnSlow, Options{})
	g.client.Timeout = 100 * time.Millisecond // keep the test fast; production uses SendTimeout
	run(t, g)
	g.Report(record(t, slog.LevelError, "y"))
	waitFor(t, func() bool { _, d := g.Stats(); return d == 1 })
}

func TestForwarderReportNeverBlocks(t *testing.T) {
	_, dsn := newReceiver(t, http.StatusOK, time.Second)
	f, _ := New(dsn, Options{})
	// Not running: the queue fills. Distinct sites so the rate limit does not hide drops.
	done := make(chan struct{})
	go func() {
		for i := 0; i < QueueSize+5; i++ {
			r := slog.NewRecord(time.Now(), slog.LevelError, "m", 0)
			r.Add("i", i)
			f.reportAtSite(r, "site"+strings.Repeat("x", i)) // test seam: bypasses PC-derived site
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Report blocked on a full queue")
	}
	if _, d := f.Stats(); d != 5 {
		t.Fatalf("dropped %d, want 5", d)
	}
}

// Fix round 1, finding 4: a Report racing shutdown must not land in the
// channel after Run's len() snapshot and sit there neither sent nor counted.
// Run sets a closed flag before draining; enqueue checks it first.
func TestForwarderDropsAfterShutdown(t *testing.T) {
	_, dsn := newReceiver(t, http.StatusOK, 0)
	f, _ := New(dsn, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after ctx was cancelled")
	}

	sentBefore, droppedBefore := f.Stats()
	f.Report(record(t, slog.LevelError, "late"))
	sent, dropped := f.Stats()
	if sent != sentBefore {
		t.Fatalf("sent = %d, want unchanged at %d: a post-shutdown Report must never reach the network", sent, sentBefore)
	}
	if dropped != droppedBefore+1 {
		t.Fatalf("dropped = %d, want %d: a post-shutdown Report must be dropped and counted", dropped, droppedBefore+1)
	}
}
