// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package middleware

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/zone33hq/kissops/internal/selflog"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestRecoverTurnsPanicInto500AndLogsIt(t *testing.T) {
	logs := captureLog(t)
	mux := http.NewServeMux() // no routes registered: the panicking handler is reached directly, so the request matches nothing
	h := Recover(mux, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	out := logs.String()
	for _, want := range []string{"level=ERROR", "http: handler panicked", "panic=boom", "route=unmatched", "stack="} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "path=") {
		t.Errorf("log must never carry the concrete path:\n%s", out)
	}
}

// Review focus 4.
func TestRecoverAfterPartialWrite(t *testing.T) {
	logs := captureLog(t)
	mux := http.NewServeMux()
	h := Recover(mux, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		panic("late")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/y", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "partial" {
		t.Fatalf("got %d %q; a started response must be left as is", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "panic=late") {
		t.Fatal("a late panic was not logged")
	}
}

// TestRecoverLogsRoutePatternNotConcretePath is Finding 1 (Critical)'s
// binding requirement: public routes like GET /status/{key} carry a
// capability token in the concrete path (the key is `{slug}-{token}`), and
// privacy.ShieldString does not recognise a bare hex token sitting in a path
// segment. A panic there must log the registered ServeMux PATTERN
// ("GET /status/{key}"), never the concrete request path, so a forwarded
// error (internal/selfreport, which crosses an instance boundary) can never
// carry a live token.
func TestRecoverLogsRoutePatternNotConcretePath(t *testing.T) {
	logs := captureLog(t)
	mux := http.NewServeMux()
	mux.Handle("GET /status/{key}", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	h := Recover(mux, mux)

	const token = "0123456789abcdef0123456789abcdef01234567"
	path := "/status/myslug-" + token
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

	out := logs.String()
	if !strings.Contains(out, `route="GET /status/{key}"`) {
		t.Errorf("log missing the matched route pattern:\n%s", out)
	}
	if strings.Contains(out, token) {
		t.Errorf("log leaked the capability token:\n%s", out)
	}
	if strings.Contains(out, path) {
		t.Errorf("log leaked the concrete path:\n%s", out)
	}
}

// recordingHandler is a minimal slog.Handler that keeps every record it is
// given, cloned per slog.Record's own contract for a handler that retains a
// record past the Handle call.
type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}
func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

// panicsDeepInHelper is the function that actually panics, called from
// inside the test's handler below it. The point of
// TestRecoverStackStartsAtPanickingFunction is to prove the stack Recover
// records starts here, not at Recover's own deferred closure or at
// runtime.gopanic.
func panicsDeepInHelper() {
	panic("boom-from-helper")
}

// TestRecoverStackStartsAtPanickingFunction is the controller ruling's
// binding requirement: the recovered stack must start at the panicking
// function, not at Recover's deferred func or at runtime.gopanic. It
// installs a handler that captures slog records, panics from inside a named
// helper, pulls the "stack" attr's selflog.Stack value, resolves its first
// non-runtime frame, and asserts that frame is panicsDeepInHelper.
func TestRecoverStackStartsAtPanickingFunction(t *testing.T) {
	rh := &recordingHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(rh))
	t.Cleanup(func() { slog.SetDefault(prev) })

	mux := http.NewServeMux()
	h := Recover(mux, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panicsDeepInHelper()
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/panic", nil))

	var stack selflog.Stack
	found := false
	for _, r := range rh.records {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "stack" {
				if st, ok := a.Value.Any().(selflog.Stack); ok {
					stack = st
					found = true
				}
			}
			return true
		})
	}
	if !found {
		t.Fatal(`no "stack" attr was captured on any logged record`)
	}

	frames := runtime.CallersFrames(stack)
	var first string
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "runtime.") {
			first = f.Function
			break
		}
		if !more {
			break
		}
	}
	if !strings.HasSuffix(first, "panicsDeepInHelper") {
		t.Fatalf("first non-runtime frame = %q, want it to end with panicsDeepInHelper (the panicking function)", first)
	}
}

func TestRecoverRepanicsAbortHandler(t *testing.T) {
	mux := http.NewServeMux()
	h := Recover(mux, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer func() {
		if v := recover(); v != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler re-panicked", v)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
