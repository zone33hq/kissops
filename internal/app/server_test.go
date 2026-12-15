// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/debugbar"
	"github.com/zone33hq/kissops/internal/web/handlers"
)

// TestScopeForDeployMode pins the wiring behind spec D12: the /usage scope
// must come from cfg.DeployMode, not a hardcoded constant. A regression here
// (e.g. someone reverting to handlers.ScopeSelfHosted at the call site) would
// mean a SaaS deploy renders every org's instance-wide storage figures to
// every member — the cross-tenant disclosure the scope gate exists to
// prevent.
func TestScopeForDeployMode(t *testing.T) {
	cases := []struct {
		mode string
		want handlers.Scope
	}{
		{"saas", handlers.ScopeSaaS},
		{"self_hosted", handlers.ScopeSelfHosted},
		// Unrecognised/empty values fall back to the safer self-hosted
		// default rather than panicking; LoadConfig already rejects any
		// value that isn't "self_hosted" or "saas" before this is reached.
		{"", handlers.ScopeSelfHosted},
	}
	for _, tc := range cases {
		if got := scopeForDeployMode(tc.mode); got != tc.want {
			t.Errorf("scopeForDeployMode(%q) = %v, want %v", tc.mode, got, tc.want)
		}
	}
}

// TestDebugWrapDisabled pins that a nil ring leaves the handler untouched.
// With the flag off there must be no wrapper in the request path at all — not
// a no-op wrapper, none.
func TestDebugWrapDisabled(t *testing.T) {
	mux := http.NewServeMux()
	if got := debugWrap(mux, nil); got != http.Handler(mux) {
		t.Errorf("debugWrap(mux, nil) returned a wrapper, want the bare mux")
	}
}

func TestDebugWrapEnabledCaptures(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	ring := debugbar.NewRing(4)

	h := debugWrap(mux, ring)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/ping", nil))

	c := ring.Latest()
	if c == nil {
		t.Fatal("no capture recorded")
	}
	if c.Route != "GET /ping" {
		t.Errorf("Route = %q, want %q", c.Route, "GET /ping")
	}
}

// TestDebugTaggedDisabled pins that a nil ring leaves next untouched — the
// same off-by-default guarantee debugWrap gives at the outer site. next must
// be a comparable handler type (a *http.ServeMux, not a func literal) since
// comparing two http.HandlerFunc values panics at runtime.
func TestDebugTaggedDisabled(t *testing.T) {
	protected := http.NewServeMux()
	next := http.NewServeMux()
	if got := debugTagged(protected, next, nil); got != http.Handler(next) {
		t.Errorf("debugTagged(protected, next, nil) returned a wrapper, want next unchanged")
	}
}

// TestDebugMiddlewareInnerRouteWins pins the two-level route-tagging wiring
// NewHTTPServer actually builds: debugWrap's outer TagRoute tags the outer
// mux's catch-all pattern first; debugTagged's inner TagRoute — matched
// against protected — must overwrite it with the precise pattern (e.g.
// "GET /logs"), per TagRoute's last-write-wins rule.
//
// This composes the two real production helpers (debugWrap, debugTagged)
// through a two-level *http.ServeMux exactly as server.go wires them —
// outer.Handle("/", debugTagged(protected, ..., ring)) wrapped by
// debugWrap(outer, ring) — rather than a synthetic reimplementation of that
// shape. A regression that drops the inner TagRoute call, points it at the
// wrong mux, or reorders the appHandler composition still compiles and still
// runs, but leaves every capture labelled with the outer's generic route
// instead of the specific one. Only this test notices.
func TestDebugMiddlewareInnerRouteWins(t *testing.T) {
	protected := http.NewServeMux()
	protected.HandleFunc("GET /logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	ring := debugbar.NewRing(8)

	outer := http.NewServeMux()
	outer.Handle("/", debugTagged(protected, protected, ring))

	h := debugWrap(outer, ring)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/logs", nil))

	c := ring.Latest()
	if c == nil {
		t.Fatal("no capture recorded")
	}
	if c.Route != "GET /logs" {
		t.Errorf("Route = %q, want %q (debugTagged's inner tag over `protected` must win over debugWrap's outer catch-all tag)", c.Route, "GET /logs")
	}
}

// TestNewHTTPServerTagsInnerRouteWhenDebugBarEnabled drives a real request
// through the actual handler NewHTTPServer builds — not a hand-assembled
// stand-in for it. TestDebugMiddlewareInnerRouteWins above pins that
// debugWrap and debugTagged compose correctly when called the right way; it
// does not, and cannot, catch a mistake at the real call site in
// NewHTTPServer (server.go, in the mux.Handle("/", ...) block): deleting the
// debugTagged(...) call, passing the wrong mux as its first argument, or
// reordering the composition would all still compile, still return 200, and
// still leave DebugRing.Latest().Route reading the outer mux's generic "/"
// route instead of "GET /logs". Only a test that fires a request at
// srv.Handler itself notices.
//
// /logs sits behind auth.RequireUser, so an unauthenticated GET would be
// redirected before ever reaching the inner TagRoute — and every capture
// would then read "/" for the wrong reason (no user, not broken wiring),
// which would defeat the point of this test. So this logs in first via the
// JSON API (POST /api/v1/auth/login) and carries the resulting session
// cookie on the follow-up request. Per this codebase's documented auth
// quirk, that endpoint returns the signed cookie value in the JSON response
// body (loginResponse.SignedCookie), not via a Set-Cookie header — see
// AuthAPIDeps.Login in internal/web/handlers/projects_api.go — so it's read
// out of the body and set explicitly as the "sess" cookie (the name
// auth.SessionMiddleware / auth.IssueSessionCookie use) on the /logs request.
// TestFaviconDoesNotRenderTheHomePage pins a fix for a real production cost.
//
// Browsers request /favicon.ico unprompted on every page view. With no route
// for it, ServeMux matched the "/" subtree and ran the entire authenticated
// home handler — 27 queries including an N+1 — and returned ~10 KB of HTML as
// the body of a favicon request, on every navigation, for every user.
//
// It stayed invisible because middleware.Timing deliberately discards traffic
// that resolves to pattern "GET /" with a non-root path, so the cost never
// reached the latency figures on /usage. The debug bar surfaced it: the badge
// reported the favicon's 27-query capture instead of the page's own.
//
// The Content-Length assertion is the load-bearing one. A status check alone
// would pass if the home handler ever started returning 204.
func TestFaviconDoesNotRenderTheHomePage(t *testing.T) {
	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
	}
	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer c.Close()

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))

	if rec.Code != http.StatusNoContent {
		t.Errorf("GET /favicon.ico: status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if n := rec.Body.Len(); n != 0 {
		t.Errorf("GET /favicon.ico returned a %d-byte body; it must not fall through to the home handler", n)
	}
}

// TestRobotsTxtDisallowsEverything: an instance is a private tool on a public
// address, and nothing on it belongs in a search index. Without this route
// crawlers got a redirect to /login (anonymous) and kept probing ingest,
// installer and capability URLs, which a search console then reports as
// errors. Status pages are capability URLs: indexing one would publish its
// token. The test asks anonymously, as a crawler does.
func TestRobotsTxtDisallowsEverything(t *testing.T) {
	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
	}
	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer c.Close()

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt: status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("GET /robots.txt: Content-Type = %q, want text/plain", ct)
	}
	if body := rec.Body.String(); body != "User-agent: *\nDisallow: /\n" {
		t.Errorf("GET /robots.txt: body = %q, want a disallow-all", body)
	}
}

// TestUnmatchedPathsDoNotRenderTheHomePage is the general form of the favicon
// bug. "GET /" is a subtree pattern, so ServeMux hands the home handler every
// path nothing else claims. Before the guard in HomeHandler.Index, each of
// these returned HTTP 200 with ~10 KB of authenticated home page and ran 27
// queries including an N+1 — for browser auto-requests and typos. These are
// exercised authenticated because that is where the cost fell: the handler is
// behind auth.RequireUser, so anonymous probes were redirected before it.
//
// Asserting on the body size as well as the status is what makes this a real
// guard: a status-only check would pass if the handler started returning 200
// with a stub, and the whole point is that no query work happens.
func TestUnmatchedPathsDoNotRenderTheHomePage(t *testing.T) {
	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
		DebugBar:                  true,
	}
	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer c.Close()

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"email":"admin@example.com","password":"test-pass-12345"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login: status = %d", loginRec.Code)
	}
	var loginResp struct {
		SignedCookie string `json:"signed_cookie"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}

	for _, path := range []string{
		"/apple-touch-icon.png",
		"/.well-known/appspecific/com.chrome.devtools.json",
		"/wp-admin/setup.php",
		"/this-page-does-not-exist",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "sess", Value: loginResp.SignedCookie})
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s (authenticated): status = %d, want 404", path, rec.Code)
		}
		if n := rec.Body.Len(); n > 100 {
			t.Errorf("GET %s returned a %d-byte body; it is rendering the home page instead of 404ing", path, n)
		}
	}

	// The real home page must still work.
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeReq.AddCookie(&http.Cookie{Name: "sess", Value: loginResp.SignedCookie})
	homeRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(homeRec, homeReq)
	if homeRec.Code != http.StatusOK {
		t.Fatalf("GET / : status = %d, want 200 — the guard must not break the real home page", homeRec.Code)
	}
}

func TestNewHTTPServerTagsInnerRouteWhenDebugBarEnabled(t *testing.T) {
	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"), // 32 bytes, >=32
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
		DebugBar:                  true,
	}

	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer c.Close()
	if c.DebugRing == nil {
		t.Fatal("Build with DebugBar:true left DebugRing nil")
	}

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"email":"admin@example.com","password":"test-pass-12345"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login: status = %d, body = %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		SignedCookie string `json:"signed_cookie"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v (body: %s)", err, loginRec.Body.String())
	}
	if loginResp.SignedCookie == "" {
		t.Fatal("login response had an empty signed_cookie")
	}

	logsReq := httptest.NewRequest(http.MethodGet, "/logs", nil)
	logsReq.AddCookie(&http.Cookie{Name: "sess", Value: loginResp.SignedCookie})
	logsRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(logsRec, logsReq)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET /logs: status = %d, body = %s", logsRec.Code, logsRec.Body.String())
	}

	capture := c.DebugRing.Latest()
	if capture == nil {
		t.Fatal("no capture recorded for GET /logs")
	}
	if capture.Route != "GET /logs" {
		t.Errorf("Route = %q, want %q — the inner debugTagged call at server.go's mux.Handle(\"/\", ...) site must overwrite the outer mux's catch-all tag", capture.Route, "GET /logs")
	}
	// The route label alone doesn't prove SQL was captured — Build's
	// sqlite.WithQueryRecorder() wiring (wire.go) could be missing entirely
	// and this test would still pass on the Route assertion above, since
	// TagRoute only needs the recorder to exist on the context, not the
	// instrumented driver to be behind it. A real authenticated GET /logs
	// runs a session lookup, ListProjects (chromeMW), and the logs query
	// itself — comfortably more than zero statements.
	if len(capture.Queries) == 0 {
		t.Fatal("no SQL captured for a real authenticated GET /logs — the instrumented driver is not wired in")
	}
}
