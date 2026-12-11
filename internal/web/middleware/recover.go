// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime"

	"github.com/zone33hq/kissops/internal/selflog"
)

// Recover turns a handler panic into a logged error and a 500 (spec I13).
// The log line carries the panicking stack as a selflog.Stack, which the
// self-report forwarder turns into real frames, and the ServeMux route
// PATTERN the request matched (e.g. "GET /status/{key}"), never the
// concrete request path: several public routes embed a capability token in
// the path itself (GET /status/{key} where key is "{slug}-{token}",
// /ping/{token}), and privacy.ShieldString does not recognise a bare hex
// token sitting in a path segment, so logging the path could forward a live
// token to wherever this log line ends up — including across an instance
// boundary via internal/selfreport. A route that matched nothing logs
// "unmatched" rather than an empty pattern.
//
// mux and next are deliberately separate parameters, mirroring
// middleware.Timing: mux is used only for pattern resolution —
// (*http.ServeMux).Handler(r) returns the matched pattern (and the handler
// that would run) without dispatching — while next is what actually serves
// the request, and may wrap mux with more middleware of its own.
//
// http.ErrAbortHandler is re-panicked: net/http uses it to abort a response
// on purpose.
func Recover(mux *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &startedWriter{ResponseWriter: w}
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler {
				panic(v)
			}
			pcs := make([]uintptr, 64)
			n := runtime.Callers(3, pcs) // skip runtime.Callers, this deferred func and runtime.gopanic: the stack starts at the panicking function
			_, pattern := mux.Handler(r)
			if pattern == "" {
				pattern = "unmatched"
			}
			slog.Error("http: handler panicked",
				"panic", fmt.Sprint(v), "method", r.Method, "route", pattern,
				"stack", selflog.Stack(pcs[:n]))
			if !sw.started {
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

// startedWriter remembers whether the response has begun, so Recover does
// not write a second status line after a handler already sent one.
type startedWriter struct {
	http.ResponseWriter
	started bool
}

func (s *startedWriter) WriteHeader(code int) { s.started = true; s.ResponseWriter.WriteHeader(code) }
func (s *startedWriter) Write(b []byte) (int, error) {
	s.started = true
	return s.ResponseWriter.Write(b)
}
func (s *startedWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter } // keeps http.ResponseController (Flush, deadlines) working for SSE/streaming handlers
