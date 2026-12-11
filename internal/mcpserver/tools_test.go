// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/domain"
)

func TestReadTool_ReturnsTheServerBodyAndSendsTheHints(t *testing.T) {
	const body = `{"logs": [{"ts":"2026-09-14T10:00:00Z","raw":"a <b> & ‹email:0123456789›"}],  "next_cursor": "bzo1MA"}`
	host, seen := fakeAgentAPI(t, []string{domain.SignalLogsApp}, map[string]fakeReply{
		"/api/v1/agent/logs": {status: http.StatusOK, body: body}})
	cs := connect(t, host)
	text, isErr := callTool(t, cs, "kissops_logs_search", map[string]any{"category": "app", "q": "time out", "limit": 5})
	if isErr || text != body {
		t.Fatalf("text = %q (error %v), want the server's body byte for byte", text, isErr)
	}
	s := seen()
	want := seenRequest{"/api/v1/agent/logs", "category=app&limit=5&q=time+out", "Bearer " + unitKey, "kissops_logs_search", "unit-client/9.9"}
	if s[len(s)-1] != want {
		t.Errorf("request = %+v, want %+v", s[len(s)-1], want)
	}
}

// An empty project or category is left out of the query, never sent as
// ?project= (which the server refuses with 400 invalid_project).
func TestReadTool_OmitsEmptyProjectAndCategory(t *testing.T) {
	host, seen := fakeAgentAPI(t, domain.AgentSignals, map[string]fakeReply{
		"/api/v1/agent/logs":   {status: http.StatusOK, body: `{"logs":[]}`},
		"/api/v1/agent/status": {status: http.StatusOK, body: `{}`}})
	cs := connect(t, host)
	for _, tc := range []struct {
		tool, path string
		args       map[string]any
	}{
		{"kissops_logs_search", "/api/v1/agent/logs", map[string]any{"project": "", "category": ""}},
		{"kissops_status", "/api/v1/agent/status", map[string]any{"project": ""}},
	} {
		if text, isErr := callTool(t, cs, tc.tool, tc.args); isErr {
			t.Fatalf("%s: tool error %s", tc.tool, text)
		}
		s := seen()
		if got := s[len(s)-1]; got.Path != tc.path || got.Query != "" {
			t.Errorf("%s: request %s?%s, want %s with no query", tc.tool, got.Path, got.Query, tc.path)
		}
	}

	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		raw, _ := json.Marshal(tool.InputSchema)
		var schema struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
			Required []string `json:"required"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s: input schema %s: %v", tool.Name, raw, err)
		}
		switch tool.Name {
		case "kissops_logs_context", "kissops_error_get":
			continue // project names the log line or narrows one lookup there
		}
		if p, ok := schema.Properties["project"]; ok && !strings.Contains(p.Description, "omit for every project in the key's scope") {
			t.Errorf("%s: project description = %q", tool.Name, p.Description)
		}
		if c, ok := schema.Properties["category"]; ok && !strings.Contains(c.Description, "omit for every category the key can read") {
			t.Errorf("%s: category description = %q", tool.Name, c.Description)
		}
	}
}

func TestReadTool_APIErrorsAreToolErrors(t *testing.T) {
	host, _ := fakeAgentAPI(t, domain.AgentSignals, map[string]fakeReply{
		"/api/v1/agent/logs": {status: http.StatusForbidden,
			body: `{"error":"signal_not_granted","message":"this agent key is not granted logs:audit","signal":"logs:audit"}`},
		"/api/v1/agent/status": {status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "7"},
			body: `{"error":"rate_limited","message":"agent keys are limited to 60 requests a minute"}`},
		"/api/v1/agent/hosts": {status: http.StatusUnauthorized,
			body: `{"error":"unauthorized","message":"unknown, expired or revoked agent key"}`},
		"/api/v1/agent/monitors": {status: http.StatusBadRequest,
			body: `{"error":"invalid_project","message":"project must be a project slug or id; omit it for every project"}`},
		"/api/v1/agent/logs/context": {status: http.StatusBadRequest,
			body: `{"error":"unknown_category","message":"category must be one of app, access, audit"}`},
	})
	cs := connect(t, host)
	for _, tc := range []struct {
		tool string
		args map[string]any
		want apiclient.AgentError
	}{
		{"kissops_logs_search", map[string]any{"category": "audit"},
			apiclient.AgentError{Status: 403, Code: "signal_not_granted", Message: "this agent key is not granted logs:audit", Signal: "logs:audit"}},
		{"kissops_status", nil,
			apiclient.AgentError{Status: 429, Code: "rate_limited", Message: "agent keys are limited to 60 requests a minute", RetryAfterSeconds: 7}},
		{"kissops_hosts_list", nil,
			apiclient.AgentError{Status: 401, Code: "unauthorized", Message: "unknown, expired or revoked agent key"}},
		{"kissops_alert_get", map[string]any{"id": "al_nope"},
			apiclient.AgentError{Status: 404, Code: "not_found", Message: "unknown agent route"}},
		{"kissops_monitors_list", map[string]any{"project": " "},
			apiclient.AgentError{Status: 400, Code: "invalid_project", Message: "project must be a project slug or id; omit it for every project"}},
		{"kissops_logs_context", map[string]any{"project": "shop", "category": "debug", "ts": "2026-09-14T10:00:00Z"},
			apiclient.AgentError{Status: 400, Code: "unknown_category", Message: "category must be one of app, access, audit"}},
	} {
		text, isErr := callTool(t, cs, tc.tool, tc.args)
		var got apiclient.AgentError
		if err := json.Unmarshal([]byte(text), &got); err != nil || !isErr || got != tc.want {
			t.Errorf("%s: error %v, text %q, want the tool error %+v", tc.tool, isErr, text, tc.want)
		}
	}
}

// TestClientName_SanitizesControlCharsAndCapsLength pins Minor 5: the MCP
// client's self-reported name/version become the X-KissOPS-Client header,
// so control characters (which Go's net/http would otherwise reject the
// whole request over, or which could otherwise smuggle header-injection-
// shaped text into the audit log) are stripped, and the result is capped at
// 100 bytes so an oversized name cannot bloat every request.
func TestClientName_SanitizesControlCharsAndCapsLength(t *testing.T) {
	if got := sanitizeClientHeader("evil\r\nX-Injected: true"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("sanitizeClientHeader(%q) = %q, still has CR/LF", "evil\r\nX-Injected: true", got)
	}
	big := strings.Repeat("a", 200<<10) // 200 KB
	got := sanitizeClientHeader(big)
	if len(got) > 100 {
		t.Errorf("sanitizeClientHeader of a 200 KB name = %d bytes, want <= 100", len(got))
	}
}

// TestReadTool_ClientHeaderIsSanitizedEndToEnd drives the sanitization
// through an actual tool call: a client that announces a name with CRLF and
// an oversized version must still produce a usable, bounded
// X-KissOPS-Client header, and the call must still succeed (no header
// injection breaks the request).
func TestReadTool_ClientHeaderIsSanitizedEndToEnd(t *testing.T) {
	host, seen := fakeAgentAPI(t, domain.AgentSignals, map[string]fakeReply{
		"/api/v1/agent/status": {status: http.StatusOK, body: `{}`}})
	ctx := context.Background()
	s, err := New(ctx, Options{Host: host, Token: unitKey, Version: "test"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	st, ct := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server Connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "evil\r\nX-Injected: true", Version: strings.Repeat("v", 200<<10)}, nil).
		Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	if _, isErr := callTool(t, cs, "kissops_status", nil); isErr {
		t.Fatal("kissops_status errored with a hostile clientInfo")
	}
	s2 := seen()
	last := s2[len(s2)-1]
	if strings.ContainsAny(last.Client, "\r\n") {
		t.Errorf("X-KissOPS-Client leaked CR/LF: %q", last.Client)
	}
	if len(last.Client) > 100 {
		t.Errorf("X-KissOPS-Client = %d bytes, want <= 100: %q", len(last.Client), last.Client)
	}
}

// TestReadTool_RefusesEmptyRequiredStrings pins Minor 10: an empty required
// string argument (an id, a group_key, a log line's ts/project/category) is
// a clean argument error rejected by the input schema, never a pointless
// round trip to the agent API.
func TestReadTool_RefusesEmptyRequiredStrings(t *testing.T) {
	host, seen := fakeAgentAPI(t, domain.AgentSignals, nil)
	cs := connect(t, host)
	before := len(seen())
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"kissops_alert_get", map[string]any{"id": ""}},
		{"kissops_error_get", map[string]any{"group_key": ""}},
		{"kissops_logs_context", map[string]any{"project": "", "category": "app", "ts": "2026-09-14T10:00:00Z"}},
		{"kissops_logs_context", map[string]any{"project": "shop", "category": "", "ts": "2026-09-14T10:00:00Z"}},
		{"kissops_logs_context", map[string]any{"project": "shop", "category": "app", "ts": ""}},
	} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
		if err != nil {
			t.Fatalf("%s %v: CallTool: %v", tc.tool, tc.args, err)
		}
		if !res.IsError {
			t.Errorf("%s %v: accepted an empty required string", tc.tool, tc.args)
		}
	}
	if got := len(seen()); got != before {
		t.Errorf("an empty required string reached the server: %d new requests", got-before)
	}
}

func TestReadTool_RefusesArgumentsItDoesNotDeclare(t *testing.T) {
	host, seen := fakeAgentAPI(t, nil, nil)
	cs := connect(t, host)
	before := len(seen())
	if text, isErr := callTool(t, cs, "kissops_status", map[string]any{"projetc": "shop"}); !isErr {
		t.Errorf("a misspelled argument was accepted: %s", text)
	}
	if len(seen()) != before {
		t.Error("a call with invalid arguments reached the server")
	}
}
