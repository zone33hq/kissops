// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package middleware holds HTTP middleware that is not authentication.
package middleware

import (
	"net/http"
	"reflect"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// Observer receives one render-latency sample per request.
type Observer interface {
	Observe(org domain.OrgID, route string, ms int64)
}

// redirectHandlerType is the concrete type ServeMux uses internally for its
// own canonical-path redirects (trailing-slash mismatch against a subtree
// pattern, "//", ".." segments): it constructs them via the exported
// http.RedirectHandler, so calling that constructor ourselves gives us
// something to compare against via reflection — without ever writing out the
// handler's actual (unexported) type name. See isMuxRedirect.
var redirectHandlerType = reflect.TypeOf(http.RedirectHandler("", http.StatusMovedPermanently))

// isMuxRedirect reports whether h is ServeMux's own internally-generated
// canonicalization-redirect handler rather than a registered application
// handler.
//
// This is deliberately a type check, not a status-code check. The status
// code ServeMux uses for these redirects is an implementation detail that
// has already changed once (301 under the legacy Go-1.21 mux, selectable via
// GODEBUG=httpmuxgo121=1; 307 under the default Go 1.22+ mux) — a check
// pinned to specific numbers would need updating every time that changes,
// and would also have to special-case which 3xx codes application handlers
// are allowed to use for real work (e.g. 303 See Other after POST, used
// throughout internal/web/handlers). Both mux implementations build their
// redirect handler via the exported http.RedirectHandler constructor, so
// comparing concrete types via reflect.TypeOf catches both uniformly, only
// ever matches mux-synthesized redirects (no handler in this codebase
// constructs one directly — real redirects go through http.Redirect inside
// a plain handler func), and needs no update if the status code changes
// again.
func isMuxRedirect(h http.Handler) bool {
	return reflect.TypeOf(h) == redirectHandlerType
}

// Timing records each request's duration against the ServeMux pattern it
// matched (e.g. "GET /groups/{group_key}"), never the concrete path, then
// dispatches to next.
//
// mux and next are deliberately separate parameters. mux is used only for
// pattern resolution — (*http.ServeMux).Handler(r) returns the matched
// pattern (and the handler that would run) without dispatching, which is how
// the pattern is read without an outer middleware ever observing
// Request.Pattern (ServeMux sets that field on a clone it passes to the
// matched handler). next is what actually serves the request, and it may wrap
// mux with more middleware of its own (e.g. a chrome/session-data loader) —
// whatever next does happens *inside* the timed span, which is the point:
// callers that need a per-request DB read (project list for the nav, etc.) to
// count toward the measured latency pass next = someMiddleware(mux) rather
// than next = mux directly.
//
// Requests that match no route are not recorded — they are 404 noise and would
// otherwise be attributed to the catch-all pattern. Neither are requests mux
// answers with its own canonical-path redirect (see isMuxRedirect): the real
// handler never runs for those, so recording one would attribute a
// near-zero-latency sample to a route that did no work, dragging down its
// reported latency.
//
// "GET /" gets the same treatment for a different reason: registered as a
// subtree pattern, it is ServeMux's fallback match for literally any path
// nothing else claims — so every stray bot probe (/wp-admin/setup.php and
// friends) resolves to it too. Attributing that noise to the home page would
// silently drag down its reported latency the same way an unmatched-route
// leak would, so it is recorded only when the path is the literal root.
//
// Recording happens in a defer so a panicking handler is still measured; the
// panic continues to propagate to the outer recovery middleware.
func Timing(mux *http.ServeMux, next http.Handler, obs Observer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := mux.Handler(r)
		if pattern == "" || isMuxRedirect(h) || (pattern == "GET /" && r.URL.Path != "/") {
			next.ServeHTTP(w, r)
			return
		}
		org, _ := auth.ActiveOrgFromContext(r.Context())
		start := time.Now()
		defer func() {
			obs.Observe(org, pattern, time.Since(start).Milliseconds())
		}()
		next.ServeHTTP(w, r)
	})
}
