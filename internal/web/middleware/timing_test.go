// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type fakeObserver struct {
	org   domain.OrgID
	route string
	calls int
	ms    int64
}

func (f *fakeObserver) Observe(org domain.OrgID, route string, ms int64) {
	f.org, f.route = org, route
	f.calls++
	f.ms = ms
}

func TestTimingRecordsRoutePattern(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /groups/{group_key}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	obs := &fakeObserver{}
	h := Timing(mux, mux, obs)

	req := httptest.NewRequest("GET", "/groups/abc123", nil)
	req = req.WithContext(auth.WithActiveOrgForTest(req.Context(), "org_1"))
	h.ServeHTTP(httptest.NewRecorder(), req)

	if obs.calls != 1 {
		t.Fatalf("Observe called %d times, want 1", obs.calls)
	}
	// The template, not the concrete id — otherwise every id is a new series.
	if obs.route != "GET /groups/{group_key}" {
		t.Errorf("route = %q, want the pattern template", obs.route)
	}
	if obs.org != "org_1" {
		t.Errorf("org = %q, want org_1", obs.org)
	}
}

func TestTimingUnmatchedRouteNotRecorded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /known", func(w http.ResponseWriter, r *http.Request) {})
	obs := &fakeObserver{}
	h := Timing(mux, mux, obs)

	req := httptest.NewRequest("GET", "/definitely-not-registered", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if obs.calls != 0 {
		t.Errorf("Observe called %d times for unmatched route, want 0", obs.calls)
	}
}

func TestTimingSkipsMuxCanonicalRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /foo/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	obs := &fakeObserver{}
	h := Timing(mux, mux, obs)

	// No trailing slash: ServeMux answers with its own redirect to "/foo/"
	// instead of running the registered handler. That is not real work and
	// must not be recorded.
	req := httptest.NewRequest("GET", "/foo", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if obs.calls != 0 {
		t.Errorf("Observe called %d times for mux canonical redirect, want 0", obs.calls)
	}

	// The canonical request to the same route is real work and must still
	// be recorded.
	req2 := httptest.NewRequest("GET", "/foo/", nil)
	h.ServeHTTP(httptest.NewRecorder(), req2)
	if obs.calls != 1 {
		t.Errorf("Observe called %d times for canonical request, want 1", obs.calls)
	}
	if obs.route != "GET /foo/" {
		t.Errorf("route = %q, want GET /foo/", obs.route)
	}
}

func TestTimingCatchAllRootOnlyRecordsRootPath(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {})
	obs := &fakeObserver{}
	h := Timing(mux, mux, obs)

	// "GET /" is a subtree pattern: ServeMux resolves any unregistered path to
	// it (bot probes like /wp-admin/setup.php in particular). That must not be
	// recorded against the home page's timings.
	req := httptest.NewRequest("GET", "/no-such-page", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if obs.calls != 0 {
		t.Errorf("Observe called %d times for /no-such-page under the root catch-all, want 0", obs.calls)
	}

	// The real root request must still be recorded.
	req2 := httptest.NewRequest("GET", "/", nil)
	h.ServeHTTP(httptest.NewRecorder(), req2)
	if obs.calls != 1 {
		t.Errorf("Observe called %d times for GET /, want 1", obs.calls)
	}
	if obs.route != "GET /" {
		t.Errorf("route = %q, want GET /", obs.route)
	}
}

func TestTimingSurvivesHandlerPanic(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /boom", func(w http.ResponseWriter, r *http.Request) {
		panic("handler exploded")
	})
	obs := &fakeObserver{}
	h := Timing(mux, mux, obs)

	req := httptest.NewRequest("GET", "/boom", nil)
	defer func() {
		if recover() == nil {
			t.Fatal("panic should propagate to the outer recovery middleware")
		}
		if obs.calls != 1 {
			t.Errorf("Observe called %d times, want 1 (recorded before unwinding)", obs.calls)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), req)
}

// TestTimingMeasuresDispatchSideWork pins the reason mux and next are separate
// parameters: dispatch-side work (e.g. chromeMW's per-request project-list
// query in server.go) must land inside the measured span, not before it. If
// Timing measured only time spent inside mux.ServeHTTP — or if a future
// change went back to passing mux as its own dispatch target — this would
// pass with an observed duration near zero regardless of next's delay,
// silently making a real slowdown invisible on /usage (the exact failure mode
// that motivated this feature: pool contention rendering as fast pages).
func TestTimingMeasuresDispatchSideWork(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	const dispatchDelay = 30 * time.Millisecond
	// Stands in for a middleware layered between Timing and the matched
	// handler that does its own per-request work before dispatching further
	// (chromeMW's ListProjects call, in production).
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(dispatchDelay)
		mux.ServeHTTP(w, r)
	})

	obs := &fakeObserver{}
	h := Timing(mux, next, obs)

	req := httptest.NewRequest("GET", "/slow", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if obs.calls != 1 {
		t.Fatalf("Observe called %d times, want 1", obs.calls)
	}
	if obs.ms < dispatchDelay.Milliseconds() {
		t.Errorf("observed %dms, want >= %dms — dispatch-side work before the matched handler must count toward the measured latency", obs.ms, dispatchDelay.Milliseconds())
	}
}
