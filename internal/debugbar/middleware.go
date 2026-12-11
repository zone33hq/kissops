// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"net/http"
	"strings"
)

// skipPrefixes are paths that never produce a capture.
//
//   - /debug/ — otherwise the badge measures the badge and the ring fills with
//     its own reads.
//   - /static/ — the asset FileServer (server.go:74) runs zero queries per
//     request, but a page pulling ten assets would flush ten real captures out
//     of a 200-entry ring within a couple of navigations.
var skipPrefixes = []string{"/static/", "/debug/"}

func skipPath(p string) bool {
	for _, prefix := range skipPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// CaptureMiddleware wraps the whole server handler: it creates the request's
// Recorder, puts it on the context, and pushes the finished Capture into ring.
//
// Named CaptureMiddleware rather than the plan's bare "Capture" because that
// identifier is already the Task 1 struct (debugbar.go:33) holding one
// finished request — a type and a top-level func cannot share a name in the
// same Go package.
//
// It sits outside auth deliberately (spec D10/D14), so the session lookup and
// every ingest / JSON-API request land inside the captured window. The cost is
// that it cannot see context values inner middleware sets, which is why route
// attribution is TagRoute's job rather than this function's.
func CaptureMiddleware(next http.Handler, ring *Ring) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if skipPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		rec := NewRecorder(0)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			ring.Push(rec.Finish(r.Method, r.URL.Path, sw.status))
		}()
		next.ServeHTTP(sw, r.WithContext(WithRecorder(r.Context(), rec)))
	})
}

// TagRoute resolves the ServeMux pattern for this request and records it on the
// recorder, then dispatches to next.
//
// mux is used only for the lookup: (*http.ServeMux).Handler(r) returns the
// matched pattern without dispatching, which is how the pattern is read from
// outside the mux (Request.Pattern is set on a clone ServeMux passes to the
// matched handler, so an enclosing middleware never sees it).
//
// Apply this at every mux level. Calls are last-write-wins, so the innermost —
// most specific — pattern is the one that survives: a request to /logs is
// tagged "/" by the outer mux (outer.Handle("/", …) carries no method verb,
// so that is the pattern that resolves), then "GET /logs" by the inner one.
func TagRoute(mux *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rec := RecorderFrom(r.Context()); rec != nil {
			if _, pattern := mux.Handler(r); pattern != "" {
				rec.SetRoute(pattern)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter remembers the status code for the capture.
type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer, so wrapping
// does not break flushing or deadline control for any handler that uses it.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
