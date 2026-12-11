// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// testAgentKey is a fake agent key, built by concatenation so no scanner
// takes the fixture for a real one.
var testAgentKey = "kagt_" + "TESTONLY000000000000000000000000"

// agentSeen is what the fake agent API saw of one request.
type agentSeen struct {
	path, query, auth, tool, client string
}

// fakeAgentServer answers every request with status, header and body, and
// records it.
func fakeAgentServer(t *testing.T, status int, header map[string]string, body string) (*Client, func() []agentSeen) {
	t.Helper()
	var mu sync.Mutex
	var seen []agentSeen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, agentSeen{r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"),
			r.Header.Get("X-KissOPS-Tool"), r.Header.Get("X-KissOPS-Client")})
		mu.Unlock()
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, testAgentKey), func() []agentSeen {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func TestAgentGet_SendsKeyHintsAndQueryAndKeepsTheBody(t *testing.T) {
	// Odd spacing and HTML characters: the client must hand back these exact
	// bytes, never a re-encoding.
	const body = `{"logs": [{"raw":"a <b> & c"}],  "next_cursor": ""}`
	c, seen := fakeAgentServer(t, http.StatusOK, nil, body)
	got, err := c.AgentLogs(context.Background(), AgentCall{Tool: "kissops_logs_search", Client: "claude-code/2.1.0"},
		AgentLogsQuery{Category: "app", Q: "time out", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Errorf("body = %s, want the server's bytes %s", got, body)
	}
	want := agentSeen{"/api/v1/agent/logs", "category=app&limit=10&q=time+out", "Bearer " + testAgentKey, "kissops_logs_search", "claude-code/2.1.0"}
	if s := seen(); len(s) != 1 || s[0] != want {
		t.Errorf("requests = %+v, want [%+v]", s, want)
	}
}

func TestAgentHelpers_BuildEachRoute(t *testing.T) {
	c, seen := fakeAgentServer(t, http.StatusOK, nil, `{}`)
	ctx, call := context.Background(), AgentCall{Tool: "t", Client: "c"}
	for _, tc := range []struct {
		name        string
		do          func() (json.RawMessage, error)
		path, query string
	}{
		{"status", func() (json.RawMessage, error) { return c.AgentStatus(ctx, call, AgentProjectQuery{Project: "shop"}) },
			"/api/v1/agent/status", "project=shop"},
		{"alerts", func() (json.RawMessage, error) {
			return c.AgentAlerts(ctx, call, AgentAlertsQuery{Status: "open", Since: "24h", Cursor: "bzo1MA", Limit: 5})
		}, "/api/v1/agent/alerts", "cursor=bzo1MA&limit=5&since=24h&status=open"},
		{"alert", func() (json.RawMessage, error) { return c.AgentAlert(ctx, call, AgentAlertQuery{ID: "al_1"}) },
			"/api/v1/agent/alerts/al_1", ""},
		{"groups", func() (json.RawMessage, error) {
			return c.AgentGroups(ctx, call, AgentGroupsQuery{Project: "shop", Status: "any", Q: "Card", Since: "7d"})
		}, "/api/v1/agent/groups", "project=shop&q=Card&since=7d&status=any"},
		{"group", func() (json.RawMessage, error) {
			return c.AgentGroup(ctx, call, AgentGroupQuery{GroupKey: "a/b c", Project: "shop", Events: 3})
		}, "/api/v1/agent/groups/a%2Fb%20c", "events=3&project=shop"},
		{"log context", func() (json.RawMessage, error) {
			return c.AgentLogContext(ctx, call, AgentLogContextQuery{Project: "shop", Category: "app", Source: "checkout", TS: "2026-09-14T10:00:00Z"})
		}, "/api/v1/agent/logs/context", "category=app&project=shop&source=checkout&ts=2026-09-14T10%3A00%3A00Z"},
		{"monitors", func() (json.RawMessage, error) { return c.AgentMonitors(ctx, call, AgentProjectQuery{}) },
			"/api/v1/agent/monitors", ""},
		{"hosts", func() (json.RawMessage, error) { return c.AgentHosts(ctx, call, AgentProjectQuery{Project: "p_1"}) },
			"/api/v1/agent/hosts", "project=p_1"},
	} {
		n := len(seen())
		if _, err := tc.do(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		s := seen()
		if len(s) != n+1 || s[n].path != tc.path || s[n].query != tc.query {
			t.Errorf("%s: request %+v, want path %q query %q", tc.name, s[len(s)-1], tc.path, tc.query)
		}
	}
}

func TestAgentGet_ErrorsCarryCodeMessageSignalAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		header map[string]string
		body   string
		want   AgentError
		text   string
	}{
		{"signal not granted", http.StatusForbidden, nil,
			`{"error":"signal_not_granted","message":"this agent key is not granted logs:audit","signal":"logs:audit"}`,
			AgentError{Status: 403, Code: "signal_not_granted", Message: "this agent key is not granted logs:audit", Signal: "logs:audit"},
			"HTTP 403 signal_not_granted: this agent key is not granted logs:audit"},
		{"rate limited", http.StatusTooManyRequests, map[string]string{"Retry-After": "7"},
			`{"error":"rate_limited","message":"agent keys are limited to 60 requests a minute"}`,
			AgentError{Status: 429, Code: "rate_limited", Message: "agent keys are limited to 60 requests a minute", RetryAfterSeconds: 7},
			"HTTP 429 rate_limited: agent keys are limited to 60 requests a minute (retry after 7s)"},
		{"rate limited without Retry-After", http.StatusTooManyRequests, nil,
			`{"error":"rate_limited","message":"slow down"}`,
			AgentError{Status: 429, Code: "rate_limited", Message: "slow down", RetryAfterSeconds: 1},
			"HTTP 429 rate_limited: slow down (retry after 1s)"},
		{"not JSON", http.StatusBadGateway, nil, "<html>Bad Gateway</html>\n",
			AgentError{Status: 502, Code: "http_502", Message: "<html>Bad Gateway</html>"},
			"HTTP 502 http_502: <html>Bad Gateway</html>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := fakeAgentServer(t, tc.status, tc.header, tc.body)
			_, err := c.AgentStatus(context.Background(), AgentCall{}, AgentProjectQuery{})
			var ae *AgentError
			if !errors.As(err, &ae) {
				t.Fatalf("err = %v, want *AgentError", err)
			}
			if *ae != tc.want {
				t.Errorf("error = %+v, want %+v", *ae, tc.want)
			}
			if err.Error() != tc.text {
				t.Errorf("text = %q, want %q", err.Error(), tc.text)
			}
		})
	}
}

func TestAgentGet_RefusesRedirectsAndNonJSON(t *testing.T) {
	ctx := context.Background()
	c, _ := fakeAgentServer(t, http.StatusOK, nil, "<html>login</html>")
	if _, err := c.AgentStatus(ctx, AgentCall{}, AgentProjectQuery{}); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Errorf("HTML 200: err = %v, want a not-JSON error", err)
	}
	c, _ = fakeAgentServer(t, http.StatusSeeOther, map[string]string{"Location": "/login"}, "")
	if _, err := c.AgentStatus(ctx, AgentCall{}, AgentProjectQuery{}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("303: err = %v, want a redirect error", err)
	}
}

// TestAgentGet_RefusesPlainHTTPExceptLoopback pins Minor 3: an agent key
// must never cross the network in the clear. httptest servers (used
// throughout this file) listen on loopback, so those must keep working
// unchanged; a non-loopback http host must be refused before any request is
// attempted (no DNS lookup, no dial — example.invalid would otherwise hang
// or error unpredictably).
func TestAgentGet_RefusesPlainHTTPExceptLoopback(t *testing.T) {
	c := New("http://example.invalid", testAgentKey)
	_, err := c.AgentStatus(context.Background(), AgentCall{}, AgentProjectQuery{})
	if err == nil {
		t.Fatal("plain http to a non-loopback host was allowed")
	}
	for _, want := range []string{"refusing to send an agent key over plain http", "example.invalid", "use https"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err.Error(), want)
		}
	}

	// http to loopback (127.0.0.1, localhost, ::1) is allowed, for local dev
	// and tests: each of these hosts refuses the connection (nothing listens
	// on port 1) rather than being refused by the scheme check itself.
	for _, host := range []string{"http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"} {
		c := New(host, testAgentKey)
		_, err := c.AgentStatus(context.Background(), AgentCall{}, AgentProjectQuery{})
		if err == nil || strings.Contains(err.Error(), "refusing to send") {
			t.Errorf("%s: want a connection failure, not the scheme check: %v", host, err)
		}
	}
}

// TestAgentGet_RefusesBodyOver8MB pins Minor 9: agentMaxBody was halved to
// 8 MB because a tool result carries the body twice (TextContent and
// StructuredContent), and together they must still fit under the MCP stdio
// transport's 16 MB line limit.
func TestAgentGet_RefusesBodyOver8MB(t *testing.T) {
	big := strings.Repeat("a", 8<<20+1)
	c, _ := fakeAgentServer(t, http.StatusOK, nil, `{"x":"`+big+`"}`)
	_, err := c.AgentStatus(context.Background(), AgentCall{}, AgentProjectQuery{})
	if err == nil || !strings.Contains(err.Error(), "8 MB") {
		t.Errorf("err = %v, want an 8 MB limit error", err)
	}
}

func TestAgentWhoami_Decodes(t *testing.T) {
	const body = `{"key_id":"agk_1","name":"laptop","owner":"‹email:0123456789›","access":"read","privacy":"pseudonymize",` +
		`"projects":[{"id":"p_1","slug":"shop","name":"Shop"}],"signals":["errors","logs:app"],"expires_at":"2026-10-14T00:00:00Z"}`
	c, _ := fakeAgentServer(t, http.StatusOK, nil, body)
	w, raw, err := c.AgentWhoami(context.Background(), AgentCall{})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != body {
		t.Errorf("raw = %s", raw)
	}
	if w.Name != "laptop" || w.Privacy != "pseudonymize" || !slices.Equal(w.Signals, []string{"errors", "logs:app"}) ||
		len(w.Projects) != 1 || w.Projects[0].Slug != "shop" || !w.ExpiresAt.Equal(time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("whoami = %+v", w)
	}
}
