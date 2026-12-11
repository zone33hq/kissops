// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// twoLevelChain reproduces the shape of internal/app/server.go:267 — an outer
// mux whose "/" subtree hands off to an inner mux — which is the reason this
// package needs TagRoute at all.
func twoLevelChain(ring *Ring) http.Handler {
	inner := http.NewServeMux()
	inner.HandleFunc("GET /logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	inner.HandleFunc("GET /projects/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	outer := http.NewServeMux()
	outer.Handle("GET /static/", http.StripPrefix("/static/", http.NotFoundHandler()))
	outer.HandleFunc("POST /api/{project_id}/store/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	outer.Handle("/", TagRoute(inner, inner))

	return CaptureMiddleware(TagRoute(outer, outer), ring)
}

// TestTagRouteInnerMuxWins is the assertion that catches a regression to the
// naive single-middleware design. That design compiles, runs, and produces
// plausible captures — every one of them labelled "GET /", which makes route
// attribution worthless. Only this test notices.
func TestTagRouteInnerMuxWins(t *testing.T) {
	ring := NewRing(8)
	h := twoLevelChain(ring)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/logs", nil))

	c := ring.Latest()
	if c == nil {
		t.Fatal("no capture recorded")
	}
	if c.Route != "GET /logs" {
		t.Errorf("Route = %q, want %q (outer mux tagged it %q; the inner tag must win)", c.Route, "GET /logs", "/")
	}
}

func TestTagRouteKeepsWildcardPattern(t *testing.T) {
	ring := NewRing(8)
	h := twoLevelChain(ring)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/projects/abc123", nil))

	if got := ring.Latest().Route; got != "GET /projects/{id}" {
		t.Errorf("Route = %q, want the pattern not the concrete path", got)
	}
}

// TestTagRouteTopLevelOnlyRoute: ingest traffic never reaches the inner mux, so
// the outer tag is the only one it gets — and it must be correct (spec D14).
func TestTagRouteTopLevelOnlyRoute(t *testing.T) {
	ring := NewRing(8)
	h := twoLevelChain(ring)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/proj_1/store/", nil))

	c := ring.Latest()
	if c.Route != "POST /api/{project_id}/store/" {
		t.Errorf("Route = %q, want the ingest pattern", c.Route)
	}
	if c.Status != http.StatusAccepted {
		t.Errorf("Status = %d, want 202", c.Status)
	}
}

func TestCaptureSkipsStaticAndDebug(t *testing.T) {
	for _, path := range []string{"/static/app.css", "/debug/last", "/debug/requests"} {
		ring := NewRing(8)
		h := CaptureMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), ring)

		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))

		if got := len(ring.List()); got != 0 {
			t.Errorf("%s produced %d captures, want 0", path, got)
		}
	}
}

func TestCaptureRecordsStatusAndPath(t *testing.T) {
	ring := NewRing(8)
	h := CaptureMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusTeapot)
	}), ring)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/whatever", nil))

	c := ring.Latest()
	if c.Status != http.StatusTeapot {
		t.Errorf("Status = %d, want 418", c.Status)
	}
	if c.Path != "/whatever" || c.Method != "GET" {
		t.Errorf("got %s %s, want GET /whatever", c.Method, c.Path)
	}
}

// TestCaptureRecordsUnmatchedRoutes: unlike middleware.Timing, a 404 that ran
// twelve queries is a finding, not noise (spec §4.2).
func TestCaptureRecordsUnmatchedRoutes(t *testing.T) {
	ring := NewRing(8)
	h := twoLevelChain(ring)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/no/such/page", nil))

	c := ring.Latest()
	if c == nil {
		t.Fatal("unmatched route produced no capture")
	}
	if c.Path != "/no/such/page" {
		t.Errorf("Path = %q, want /no/such/page", c.Path)
	}
}

// TestTagRouteWithoutRecorderIsSafe: TagRoute must tolerate being reached with
// capture disabled, e.g. via a skip-listed path.
func TestTagRouteWithoutRecorderIsSafe(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /x", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := TagRoute(mux, mux)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/x", nil))

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rr.Code)
	}
}
