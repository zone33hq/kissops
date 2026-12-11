// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

func agentCtx(signals []string, access domain.AgentAccess) context.Context {
	return auth.WithAgentForTest(context.Background(), &auth.AgentRequest{
		Principal: domain.AgentPrincipal{Key: domain.AgentKey{ID: "agk_1", OrgID: "org1"}},
		Scope:     domain.AgentScope{ProjectIDs: []domain.ProjectID{"p1"}, Signals: signals, Access: access},
	})
}

func TestRequireAgentRoute(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	cases := []struct {
		name    string
		rule    agentRoute
		url     string
		signals []string
		access  domain.AgentAccess
		want    int
		signal  string
	}{
		{"no signal needed", agentRoute{}, "/x", nil, domain.AgentAccessRead, 204, ""},
		{"signal granted", agentRoute{Signal: domain.SignalErrors}, "/x", []string{domain.SignalErrors}, domain.AgentAccessRead, 204, ""},
		{"signal missing", agentRoute{Signal: domain.SignalAlerts}, "/x", []string{domain.SignalErrors}, domain.AgentAccessRead, 403, domain.SignalAlerts},
		{"log category granted", agentRoute{Signal: agentSignalLogs}, "/x?category=app", []string{domain.SignalLogsApp}, domain.AgentAccessRead, 204, ""},
		{"log category missing", agentRoute{Signal: agentSignalLogs}, "/x?category=audit", []string{domain.SignalLogsApp}, domain.AgentAccessRead, 403, domain.SignalLogsAudit},
		{"unknown log category", agentRoute{Signal: agentSignalLogs}, "/x?category=other", []string{domain.SignalLogsApp}, domain.AgentAccessRead, 400, ""},
		{"any log category", agentRoute{Signal: agentSignalLogs}, "/x", []string{domain.SignalLogsAccess}, domain.AgentAccessRead, 204, ""},
		{"no log category", agentRoute{Signal: agentSignalLogs}, "/x", []string{domain.SignalErrors}, domain.AgentAccessRead, 403, "logs"},
		{"triage write, read key", agentRoute{Signal: domain.SignalAlerts, NeedsTriage: true}, "/x", []string{domain.SignalAlerts}, domain.AgentAccessRead, 403, ""},
		{"triage write, triage key", agentRoute{Signal: domain.SignalAlerts, NeedsTriage: true}, "/x", []string{domain.SignalAlerts}, domain.AgentAccessTriage, 204, ""},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, c.url, nil).WithContext(agentCtx(c.signals, c.access))
		rec := httptest.NewRecorder()
		requireAgentRoute(c.rule, ok).ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
		}
		if c.signal != "" && !strings.Contains(rec.Body.String(), `"error":"signal_not_granted"`) ||
			c.signal != "" && !strings.Contains(rec.Body.String(), `"signal":"`+c.signal+`"`) {
			t.Errorf("%s: body %s, want signal_not_granted naming %s", c.name, rec.Body.String(), c.signal)
		}
	}

	// I2: an unknown category is a fixed 400, never echoed back. The body of
	// an error lands unfiltered in agent_audit.output_gz.
	for _, cat := range []string{"other", "alice.martin@example.com"} {
		req := httptest.NewRequest(http.MethodGet, "/x?category="+cat, nil).WithContext(agentCtx(domain.AgentSignals, domain.AgentAccessRead))
		rec := httptest.NewRecorder()
		requireAgentRoute(agentRoute{Signal: agentSignalLogs}, ok).ServeHTTP(rec, req)
		want := `{"error":"unknown_category","message":"category must be one of app, access, audit"}`
		if rec.Code != http.StatusBadRequest || rec.Body.String() != want {
			t.Errorf("category=%s: %d %s, want 400 %s", cat, rec.Code, rec.Body.String(), want)
		}
	}

	rec := httptest.NewRecorder()
	requireAgentRoute(agentRoute{}, ok).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no agent in context: status %d, want 401", rec.Code)
	}
}

func TestAgentRouteForPanicsOnUndeclaredRoute(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("agentRouteFor did not panic for an undeclared agent route")
		}
	}()
	agentRouteFor("GET /api/v1/agent/not-declared")
}

// TestValidAgentSignal pins the M4b allowlist: a real domain.Signal*,
// agentSignalLogs ("logs"), or "" for none.
func TestValidAgentSignal(t *testing.T) {
	for _, s := range append([]string{"", agentSignalLogs}, domain.AgentSignals...) {
		if !validAgentSignal(s) {
			t.Errorf("validAgentSignal(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"logs:tracks", "bogus", "Errors", "logs :app"} {
		if validAgentSignal(s) {
			t.Errorf("validAgentSignal(%q) = true, want false", s)
		}
	}
}

// TestAgentRouteForPanicsOnUnknownSignal is M4b: a boot-time refusal, the
// same style as minRoleFor's panic, if an agentRoutes entry ever names a
// signal that is not a real one — a typo such as "logs:tracks" would
// otherwise silently grant or refuse nothing at all instead of failing loud.
func TestAgentRouteForPanicsOnUnknownSignal(t *testing.T) {
	const pattern = "GET /api/v1/agent/__test_unknown_signal"
	agentRoutes[pattern] = agentRoute{Signal: "logs:tracks"}
	defer delete(agentRoutes, pattern)
	defer func() {
		if recover() == nil {
			t.Fatal("agentRouteFor did not panic for an unknown signal")
		}
	}()
	agentRouteFor(pattern)
}

var agentRouteRe = regexp.MustCompile(`agent\("([A-Z]+ [^"]+)"`)

// TestEveryAgentRouteIsDeclared reads server.go: every agent() registration
// is in agentRoutes under /api/v1/agent/, and every agentRoutes entry is
// registered. The boot panic catches the first half at runtime.
func TestEveryAgentRouteIsDeclared(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, m := range agentRouteRe.FindAllStringSubmatch(string(src), -1) {
		seen[m[1]] = true
		if _, ok := agentRoutes[m[1]]; !ok {
			t.Errorf("server.go registers %s with agent() but agentRoutes does not declare it", m[1])
		}
	}
	for pattern := range agentRoutes {
		if !seen[pattern] {
			t.Errorf("agentRoutes declares %s but server.go does not register it", pattern)
		}
		if _, path, _ := strings.Cut(pattern, " "); !strings.HasPrefix(path, "/api/v1/agent/") {
			t.Errorf("agent route %s is outside /api/v1/agent/", pattern)
		}
	}
	if len(seen) == 0 {
		t.Fatal("no agent routes found in server.go; the regex has drifted")
	}
}

// agentPrefixRegistrarRe finds every literal-pattern registration in
// server.go through api(), reg(), mux.Handle() or mux.HandleFunc() — the
// registrars that gate a route on a session cookie, a kops_ key, or nothing
// at all. agent()'s own calls use a different literal ("agent(") and so are
// invisible to it by construction; its internal mux.Handle(pattern, ...) call
// passes a variable, not a string literal, so it is invisible too.
var agentPrefixRegistrarRe = regexp.MustCompile(`\b(api|reg|mux\.Handle|mux\.HandleFunc)\("([^"]+)"`)

// agentCatchAllPattern is M1's one deliberate exception: a bare-prefix
// mux.Handle registration, gated on agentKeyMW/agentAudit directly (the same
// auth agent() routes get), that answers every /api/v1/agent/* path no
// agent() registration claims. See its registration in server.go.
const agentCatchAllPattern = "/api/v1/agent/"

// TestOnlyAgentRegistersTheAgentPrefix is M4a: no registrar other than
// agent() — not api(), not reg(), not a stray mux.Handle/HandleFunc — may
// register a pattern under /api/v1/agent/, except the one documented
// catch-all. A route added there through api() or reg() would be gated on a
// session cookie or a kops_ key instead of a kagt_ agent key, defeating D5's
// auth isolation.
func TestOnlyAgentRegistersTheAgentPrefix(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range agentPrefixRegistrarRe.FindAllStringSubmatch(string(src), -1) {
		registrar, pattern := m[1], m[2]
		_, path, ok := strings.Cut(pattern, " ")
		if !ok {
			path = pattern
		}
		if !strings.HasPrefix(path, "/api/v1/agent/") {
			continue
		}
		if registrar == "mux.Handle" && path == agentCatchAllPattern {
			found = true
			continue
		}
		t.Errorf("server.go registers %q via %s(), not agent(): only agent() and the documented %q catch-all may claim /api/v1/agent/*", pattern, registrar, agentCatchAllPattern)
	}
	if !found {
		t.Error("the documented /api/v1/agent/ catch-all (mux.Handle) was not found in server.go; this test's allowlist has drifted")
	}
}
