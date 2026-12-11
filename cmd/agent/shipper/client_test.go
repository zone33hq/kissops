// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package shipper

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type script struct {
	mu    sync.Mutex
	codes []int
	seen  []*http.Request
}

func (s *script) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, r.Clone(context.Background()))
	code := 200
	if len(s.codes) > 0 {
		code, s.codes = s.codes[0], s.codes[1:]
	}
	w.WriteHeader(code)
}

func newClient(t *testing.T, codes ...int) (*Client, *script, *[]time.Duration) {
	t.Helper()
	s := &script{codes: codes}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "tok-123", 2*time.Second)
	var slept []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	return c, s, &slept
}

func TestPostRetriesOn5xxThenSucceeds(t *testing.T) {
	c, s, slept := newClient(t, 500, 500, 200)
	c.Post(context.Background(), "/v1/agent/metrics", map[string]int{"x": 1})
	if got := len(s.seen); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	if want := []time.Duration{1 * time.Second, 4 * time.Second}; len(*slept) != 2 || (*slept)[0] != want[0] || (*slept)[1] != want[1] {
		t.Fatalf("backoff = %v, want %v", *slept, want)
	}
}

func TestPostDoesNotRetryOn4xx(t *testing.T) {
	c, s, slept := newClient(t, 400)
	c.Post(context.Background(), "/v1/agent/metrics", map[string]int{"x": 1})
	if len(s.seen) != 1 || len(*slept) != 0 {
		t.Fatalf("attempts=%d sleeps=%d, want 1 and 0", len(s.seen), len(*slept))
	}
}

func TestPostGivesUpAfterBackoffExhausted(t *testing.T) {
	c, s, _ := newClient(t, 503, 503, 503, 503, 503)
	c.Post(context.Background(), "/v1/agent/metrics", nil)
	if len(s.seen) != 4 { // 1 + len(backoff)
		t.Fatalf("attempts = %d, want 4", len(s.seen))
	}
}

func TestPostStopsWhenContextCancelledDuringBackoff(t *testing.T) {
	c, s, _ := newClient(t, 500, 200)
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }
	c.Post(ctx, "/v1/agent/metrics", nil)
	if len(s.seen) != 1 {
		t.Fatalf("attempts = %d, want 1 (cancelled before retry)", len(s.seen))
	}
}

func TestPostSendsAuthAndIdentityOnEveryAttempt(t *testing.T) {
	c, s, _ := newClient(t, 500, 200)
	c.Post(context.Background(), "/v1/agent/metrics", nil)
	for i, r := range s.seen {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			t.Errorf("attempt %d: Authorization = %q", i, r.Header.Get("Authorization"))
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("attempt %d: Content-Type = %q", i, r.Header.Get("Content-Type"))
		}
	}
}
