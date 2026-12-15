// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// The anonymous surface, audited.
//
// Every route server.go registers either sits behind a user session or is
// listed in noSessionRoutes below with the reason it does not. The session
// half is proven by request, not by reading the wiring: a route that
// someone mounts on the root mux without the auth chain answers an anonymous
// request, and this test fails naming it. That is the "registered next to the
// public routes, forgot the middleware" bug class, which neither the role
// table (authz_test.go) nor the scope inventory (scope_leak_test.go) sees,
// because both assume a logged-in caller.

type noSessionClass int

const (
	// open: reachable by anyone, carries no org data (login form, static
	// assets, installers, health).
	open noSessionClass = iota
	// credential: no session, but authenticated by something else — an ingest
	// token, a capability URL, an HMAC signature. A request without that
	// credential must be refused (any non-2xx).
	credential
)

type noSessionRoute struct {
	class  noSessionClass
	reason string
}

// noSessionRoutes is the whole unauthenticated surface. Keys are patterns
// verbatim from server.go.
var noSessionRoutes = map[string]noSessionRoute{
	"GET /static/":                         {open, "embedded CSS/JS, identical for every install"},
	"GET /favicon.ico":                     {open, "204, no body"},
	"GET /robots.txt":                      {open, "constant disallow-all, identical for every install"},
	"GET /healthz":                         {open, "liveness; says ok and nothing else"},
	"GET /login":                           {open, "login form"},
	"POST /login":                          {open, "login submission; rate-limited"},
	"POST /logout":                         {open, "clears the caller's own cookie"},
	"POST /api/v1/auth/login":              {open, "JSON login"},
	"POST /login/magic":                    {open, "requests a magic link; same answer whether or not the email exists"},
	"GET /dl/install-agent.sh":             {open, "agent installer; the install command carries its own ingest token"},
	"GET /dl/install-agent.sh.sha256":      {open, "checksum of the above"},
	"GET /dl/install-cli.sh":               {open, "CLI installer"},
	"GET /dl/install-cli.sh.sha256":        {open, "checksum of the above"},
	"GET /dl/{name}":                       {open, "agent and CLI binaries, same for every org"},
	"GET /schema/kissops.json":             {open, "kissops.yaml JSON Schema, embedded, same for every org"},
	"GET /login/magic/{token}":             {credential, "the magic-link token is the credential"},
	"GET /invite/accept":                   {open, "invitee has no account yet; without a valid token it renders only an error message (with status 200, not a 4xx)"},
	"POST /invite/accept":                  {open, "invitee has no account yet; without a valid token it renders only an error message (with status 200, not a 4xx)"},
	"POST /api/{project_id}/store/":        {credential, "Sentry DSN key"},
	"POST /api/{project_id}/envelope/":     {credential, "Sentry DSN key"},
	"OPTIONS /api/{project_id}/store/":     {open, "CORS preflight: a browser sends it before the public-DSN POST, without credentials"},
	"OPTIONS /api/{project_id}/envelope/":  {open, "CORS preflight: a browser sends it before the public-DSN POST, without credentials"},
	"POST /v1/logs/{category}":             {credential, "ingest token"},
	"POST /v1/alerts":                      {credential, "routing key"},
	"POST /v1/agent/metrics":               {credential, "ingest token"},
	"POST /v1/agent/hardware":              {credential, "ingest token"},
	"POST /v1/agent/inventory":             {credential, "ingest token"},
	"POST /v1/backup/report":               {credential, "ingest token"},
	"POST /v1/backup/inventory":            {credential, "ingest token"},
	"POST /v1/backup/schedule":             {credential, "ingest token"},
	"GET /ping/{token}":                    {credential, "per-monitor token in the path"},
	"HEAD /ping/{token}":                   {credential, "per-monitor token in the path"},
	"POST /ping/{token}":                   {credential, "per-monitor token in the path"},
	"GET /v1/ping/{name}":                  {credential, "project ingest token, Bearer or Basic"},
	"HEAD /v1/ping/{name}":                 {credential, "project ingest token, Bearer or Basic"},
	"POST /v1/ping/{name}":                 {credential, "project ingest token, Bearer or Basic"},
	"POST /v1/deploys":                     {credential, "project ingest token, Bearer or Basic"},
	"GET /voice/calls/{org_id}/{alert_id}": {credential, "HMAC signature in the query"},
	"GET /status/{key}":                    {credential, "status page capability key"},
	"GET /status/{key}/index.json":         {credential, "status page capability key"},
	"GET /status/{key}/feed.atom":          {credential, "status page capability key"},
}

// anyRouteRe extracts every method-qualified pattern server.go registers, in
// the same three forms scope_leak_test.go's GET-only routeRe reads.
var anyRouteRe = regexp.MustCompile(`(?:reg|api|(?:mux|protected)\.Handle(?:Func)?)\("([A-Z]+ [^"]+)"`)

var wildcardRe = regexp.MustCompile(`\{[^}]+\}`)

func registeredPatterns(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range anyRouteRe.FindAllStringSubmatch(string(src), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	if len(out) < 150 {
		t.Fatalf("only %d routes found in server.go — the regex has drifted from how routes are registered", len(out))
	}
	return out
}

// TestAuditAnonymousRequestsAreRefused sends every registered route a request
// with no cookie, no bearer token and no Origin header (so CSRF protection
// lets it through to the auth layer), and checks the answer.
func TestAuditAnonymousRequestsAreRefused(t *testing.T) {
	ctx := context.Background()
	c, err := Build(ctx, Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	patterns := registeredPatterns(t)
	registered := map[string]bool{}
	for _, p := range patterns {
		registered[p] = true
		method, path, _ := strings.Cut(p, " ")
		url := wildcardRe.ReplaceAllString(path, "audit_x")
		ns, public := noSessionRoutes[p]

		t.Run(p, func(t *testing.T) {
			req := httptest.NewRequest(method, url, strings.NewReader("{}"))
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, req)
			code, loc := rec.Code, rec.Header().Get("Location")

			switch {
			case !public:
				// Behind the session chain: HTML gets a redirect to the login
				// page, JSON a 401. Nothing else is an acceptable answer to a
				// caller with no session — a 404 here would mean the handler
				// ran before auth did.
				toLogin := code == http.StatusSeeOther && strings.HasPrefix(loc, "/login")
				if code != http.StatusUnauthorized && !toLogin {
					t.Errorf("anonymous %s %s: status %d (Location %q), want 401 or a redirect to /login.\n"+
						"If this route is meant to be reachable without a session, add it to noSessionRoutes with a reason.",
						method, url, code, loc)
				}
			case ns.class == credential:
				if code >= 200 && code < 300 {
					t.Errorf("%s %s with no credential: status %d, want a refusal", method, url, code)
				}
			}
			if testing.Verbose() {
				kind := "session"
				if public {
					kind = [...]string{"open", "credential"}[ns.class]
				}
				t.Logf("%-10s %d %s", kind, code, p)
			}
		})
	}

	var stale []string
	for p, ns := range noSessionRoutes {
		if !registered[p] {
			stale = append(stale, p)
		}
		if ns.reason == "" {
			t.Errorf("%s: noSessionRoutes entry without a reason", p)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("noSessionRoutes names routes server.go no longer registers:\n  %s", strings.Join(stale, "\n  "))
	}
}
