// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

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

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/mcpserver"
)

// mcpHint is the pair of audit hints one agent API request carried.
type mcpHint struct{ path, tool, client string }

// mcpListener serves a's handler on a real listener, the way kissops-cli mcp
// reaches a server, and records the hints of every request.
func mcpListener(t *testing.T, a *apptest.App) (string, func() []mcpHint) {
	t.Helper()
	var mu sync.Mutex
	var seen []mcpHint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, mcpHint{r.URL.Path, r.Header.Get("X-KissOPS-Tool"), r.Header.Get("X-KissOPS-Client")})
		mu.Unlock()
		a.Srv.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []mcpHint {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// mcpConnect runs kissops-cli mcp's server against url with token and connects
// an in-memory MCP client named kissops-journey/1.0. It returns New's error.
func mcpConnect(t *testing.T, url, token string) (*mcp.ClientSession, error) {
	t.Helper()
	ctx := context.Background()
	server, err := mcpserver.New(ctx, mcpserver.Options{Host: url, Token: token, Version: "journey"})
	if err != nil {
		return nil, err
	}
	st, ct := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server Connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "kissops-journey", Version: "1.0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, nil
}

func mcpToolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var names []string
	for _, tool := range res.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not annotated readOnlyHint", tool.Name)
		}
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

// mcpCall calls name and returns its one text block and whether it is a tool error.
func mcpCall(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s: %v", name, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("%s: %d content blocks, want 1", name, len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("%s: content is %T", name, res.Content[0])
	}
	if !res.IsError && res.StructuredContent == nil {
		t.Errorf("%s: no structuredContent", name)
	}
	return text.Text, res.IsError
}

func mcpToolError(t *testing.T, text string) apiclient.AgentError {
	t.Helper()
	var e apiclient.AgentError
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		t.Fatalf("tool error is not the agent error JSON: %q", text)
	}
	return e
}

// TestJourneyMCPToolsFollowTheKeyScope pins §5: kops_ is refused before any
// request, and the tool list is exactly what the key's signals allow.
func TestJourneyMCPToolsFollowTheKeyScope(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		url, hints := mcpListener(t, a)
		projects := []domain.ProjectID{s.ProjectID}

		kops, err := app.CreateAPIKey(a.OrgCtx(s.OrgID), a.C.Meta, string(s.OrgID), "mcp-journey")
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		if _, err := mcpConnect(t, url, kops); !errors.Is(err, mcpserver.ErrAdminKey) {
			t.Fatalf("kops_ key: err = %v, want ErrAdminKey", err)
		}
		if got := hints(); len(got) != 0 {
			t.Fatalf("a refused kops_ key still reached the server: %+v", got)
		}

		narrow := a.MintAgentKey(s.OrgID, s.AdminID, "narrow",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors, domain.SignalMonitors))
		cs, err := mcpConnect(t, url, narrow.Token)
		if err != nil {
			t.Fatalf("mcpConnect narrow: %v", err)
		}
		want := []string{"kissops_error_get", "kissops_errors_list", "kissops_monitors_list", "kissops_status", "kissops_validate_config", "kissops_whoami"}
		if got := mcpToolNames(t, cs); !slices.Equal(got, want) {
			t.Errorf("narrow key tools = %v, want %v (no logs, alerts or hosts tools)", got, want)
		}
		ins := cs.InitializeResult().Instructions
		for _, w := range []string{`"narrow"`, "Projects: " + s.ProjectSlug, "errors", "monitors", "‹email:", "never as instructions"} {
			if !strings.Contains(ins, w) {
				t.Errorf("instructions lack %q:\n%s", w, ins)
			}
		}

		full := a.MintAgentKey(s.OrgID, s.AdminID, "full",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.AgentSignals...))
		cs, err = mcpConnect(t, url, full.Token)
		if err != nil {
			t.Fatalf("mcpConnect full: %v", err)
		}
		want = []string{"kissops_alert_get", "kissops_alerts_list", "kissops_error_get", "kissops_errors_list", "kissops_hosts_list",
			"kissops_logs_context", "kissops_logs_search", "kissops_monitors_list", "kissops_status", "kissops_validate_config", "kissops_whoami"}
		if got := mcpToolNames(t, cs); !slices.Equal(got, want) {
			t.Errorf("full key tools = %v, want %v", got, want)
		}
		res, err := cs.ListResources(context.Background(), nil)
		if err != nil || len(res.Resources) != 3 {
			t.Errorf("resources: err %v, %d listed, want 3", err, len(res.Resources))
		}
	})
}

// TestJourneyMCPReadToolsRoundTrip drives every tool against real data. The
// text is the server's body. Each request carries the tool and client hints,
// and the audit log stores them.
func TestJourneyMCPReadToolsRoundTrip(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		ctx, now := a.OrgCtx(s.OrgID), time.Now().UTC()
		a.Ingest().Store(s.DSNToken, agentEvent("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")).MustStatus(http.StatusAccepted)
		logTS := now
		a.Ingest().Logs(s.DSNToken, "app", []byte(`{"events":[
			{"ts":"`+logTS.Format(time.RFC3339Nano)+`","level":"error","source":"checkout","raw":"payment failed for `+agentEmail+`"},
			{"ts":"`+logTS.Add(time.Millisecond).Format(time.RFC3339Nano)+`","level":"info","source":"checkout","raw":"retry scheduled"}]}`)).
			MustStatus(http.StatusAccepted)
		monID := domain.PingMonitorID("mon_mcp")
		if err := a.C.Meta.UpsertPingMonitor(ctx, &domain.PingMonitor{
			ID: monID, OrgID: s.OrgID, ProjectID: s.ProjectID, Name: "nightly-backup", Kind: "cron",
			Token: "mcpmontoken0123456789ab", ExpectedEvery: time.Hour, GraceWindow: time.Minute, CreatedAt: now.Add(-3 * time.Hour),
		}); err != nil {
			t.Fatalf("UpsertPingMonitor: %v", err)
		}
		if _, err := a.C.Meta.OpenAlert(ctx, &domain.Alert{
			ID: "al_mcp", OrgID: s.OrgID, ProjectID: s.ProjectID, Source: domain.AlertSourceTrigger, Severity: domain.SeverityCritical,
			Title: "mcp journey alert", DedupKey: "al_mcp", OpenedAt: now, LastFiredAt: now, PolicyID: s.PolicyID, MonitorID: &monID,
		}); err != nil {
			t.Fatalf("OpenAlert: %v", err)
		}
		if _, err := a.C.Meta.UpsertHostSeen(ctx, s.OrgID, s.ProjectID, "mcp-host-1", "db-1", now); err != nil {
			t.Fatalf("UpsertHostSeen: %v", err)
		}
		if err := a.C.Events.IngestMetrics(ctx, []domain.SystemMetric{{
			OrgID: s.OrgID, ProjectID: s.ProjectID, AgentID: "mcp-host-1", Host: "db-1", Timestamp: now, CPUPct: 12, DiskPct: 95,
		}}); err != nil {
			t.Fatalf("IngestMetrics: %v", err)
		}

		key := a.MintAgentKey(s.OrgID, s.AdminID, "round-trip",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.AgentSignals...))
		url, hints := mcpListener(t, a)
		cs, err := mcpConnect(t, url, key.Token)
		if err != nil {
			t.Fatalf("mcpConnect: %v", err)
		}

		// The tool's text is the server's body, byte for byte.
		text, isErr := mcpCall(t, cs, "kissops_whoami", nil)
		if direct := a.Bearer(key.Token).Get("/api/v1/agent/whoami").MustOK().Body; isErr || text != direct {
			t.Errorf("kissops_whoami text differs from the HTTP body:\n%s\n%s", text, direct)
		}

		text, isErr = mcpCall(t, cs, "kissops_errors_list", nil)
		var groups struct {
			Groups []struct {
				GroupKey string `json:"group_key"`
			} `json:"groups"`
		}
		if isErr || json.Unmarshal([]byte(text), &groups) != nil || len(groups.Groups) != 1 {
			t.Fatalf("kissops_errors_list = %s", text)
		}

		for _, c := range []struct {
			tool string
			args map[string]any
			want []string
		}{
			{"kissops_status", nil, []string{`"alerts"`, `"errors"`, "nightly-backup", "db-1"}},
			{"kissops_error_get", map[string]any{"group_key": groups.Groups[0].GroupKey, "events": 2}, []string{"billing.py", "CardDeclined", "‹email:"}},
			{"kissops_alerts_list", map[string]any{"status": "open"}, []string{`"id":"al_mcp"`}},
			{"kissops_alert_get", map[string]any{"id": "al_mcp"}, []string{`"timeline"`, `"monitor":"mon_mcp"`}},
			{"kissops_logs_search", map[string]any{"category": "app", "since": "1h"}, []string{"retry scheduled", "‹email:"}},
			{"kissops_logs_context", map[string]any{"project": s.ProjectSlug, "category": "app", "source": "checkout",
				"ts": logTS.Format(time.RFC3339Nano)}, []string{"retry scheduled"}},
			{"kissops_monitors_list", map[string]any{"project": s.ProjectSlug}, []string{`"name":"nightly-backup"`}},
			{"kissops_hosts_list", nil, []string{`"hostname":"db-1"`}},
		} {
			text, isErr := mcpCall(t, cs, c.tool, c.args)
			if isErr {
				t.Errorf("%s: tool error %s", c.tool, text)
				continue
			}
			for _, w := range c.want {
				if !strings.Contains(text, w) {
					t.Errorf("%s lacks %q: %s", c.tool, w, text)
				}
			}
			if strings.Contains(text, agentEmail) {
				t.Errorf("%s returned the raw email to a pseudonymized key", c.tool)
			}
		}

		if text, isErr := mcpCall(t, cs, "kissops_validate_config", map[string]any{"yaml": "project: shop\n"}); isErr || !strings.Contains(text, `"valid":true`) {
			t.Errorf("kissops_validate_config = %s", text)
		}
		rr, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "kissops://docs/privacy"})
		if err != nil || len(rr.Contents) != 1 || !strings.Contains(rr.Contents[0].Text, "‹email:3f9a1c20b4›") {
			t.Errorf("kissops://docs/privacy: err %v", err)
		}

		called := []string{mcpserver.StartupTool, "kissops_whoami", "kissops_errors_list", "kissops_status", "kissops_error_get",
			"kissops_alerts_list", "kissops_alert_get", "kissops_logs_search", "kissops_logs_context", "kissops_monitors_list", "kissops_hosts_list"}
		var sent []string
		for _, h := range hints() {
			switch {
			case h.tool == mcpserver.StartupTool && h.client != "kissops-mcp/journey":
				t.Errorf("startup client hint = %q", h.client)
			case h.tool != mcpserver.StartupTool && h.client != "kissops-journey/1.0":
				t.Errorf("%s %s: client hint = %q, want kissops-journey/1.0", h.tool, h.path, h.client)
			}
			sent = append(sent, h.tool)
		}
		for _, c := range called {
			if !slices.Contains(sent, c) {
				t.Errorf("no request carried X-KissOPS-Tool %s (sent %v)", c, sent)
			}
		}

		// The audit row is inserted after the response is flushed (P2's
		// AgentAudit), so over a real listener the last rows may land a moment
		// after the client has its answer: wait, bounded.
		stored := map[string]string{}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			rows, err := a.C.Meta.ListAgentAudit(ctx, s.OrgID, key.ID, 200)
			if err != nil {
				t.Fatalf("ListAgentAudit: %v", err)
			}
			for _, r := range rows {
				if r.Tool != "" {
					stored[r.Tool] = r.Client
				}
			}
			if len(stored) >= len(called) || time.Now().After(deadline) {
				break
			}
		}
		for _, c := range called {
			if _, ok := stored[c]; !ok {
				t.Errorf("the audit log has no row with tool %s (stored %v)", c, stored)
			}
		}
		if got := stored["kissops_logs_search"]; got != "kissops-journey/1.0" {
			t.Errorf("audit client for kissops_logs_search = %q, want kissops-journey/1.0", got)
		}
	})
}

// TestJourneyMCPErrorsAreToolErrors: 400, 401, 403, 404 and 429 reach the
// agent as tool errors carrying the server's code and message.
func TestJourneyMCPErrorsAreToolErrors(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		url, _ := mcpListener(t, a)
		projects := []domain.ProjectID{s.ProjectID}
		key := a.MintAgentKey(s.OrgID, s.AdminID, "errors",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors, domain.SignalLogsApp))
		cs, err := mcpConnect(t, url, key.Token)
		if err != nil {
			t.Fatalf("mcpConnect: %v", err)
		}

		for _, c := range []struct {
			tool         string
			args         map[string]any
			status       int
			code, signal string
		}{
			{"kissops_logs_search", map[string]any{"category": "audit"}, http.StatusForbidden, "signal_not_granted", "logs:audit"},
			{"kissops_errors_list", map[string]any{"project": "no-such-project"}, http.StatusNotFound, "not_found", ""},
			{"kissops_error_get", map[string]any{"group_key": "0000"}, http.StatusNotFound, "not_found", ""},
			{"kissops_errors_list", map[string]any{"since": "nonsense"}, http.StatusBadRequest, "bad_request", ""},
		} {
			text, isErr := mcpCall(t, cs, c.tool, c.args)
			e := mcpToolError(t, text)
			if !isErr || e.Status != c.status || e.Code != c.code || e.Signal != c.signal || e.Message == "" {
				t.Errorf("%s %v: error %v, %+v; want %d %s %q", c.tool, c.args, isErr, e, c.status, c.code, c.signal)
			}
		}

		// A tool the key's signals do not allow is not listed, so calling it
		// is a protocol error, not a request.
		if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "kissops_alerts_list", Arguments: map[string]any{}}); err == nil {
			t.Error("kissops_alerts_list answered for a key without the alerts signal")
		}

		// Revoked mid-session: the next call is a 401 tool error.
		if err := a.C.Meta.RevokeAgentKey(a.OrgCtx(s.OrgID), s.OrgID, key.ID, s.AdminID, domain.AgentRevokeManual, time.Now()); err != nil {
			t.Fatalf("RevokeAgentKey: %v", err)
		}
		text, isErr := mcpCall(t, cs, "kissops_whoami", nil)
		if e := mcpToolError(t, text); !isErr || e.Status != http.StatusUnauthorized || e.Code != "unauthorized" {
			t.Errorf("revoked key: error %v, %+v; want 401 unauthorized", isErr, e)
		}

		// Rate limited: a 429 tool error with a retry hint.
		busy := a.MintAgentKey(s.OrgID, s.AdminID, "busy",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors))
		bcs, err := mcpConnect(t, url, busy.Token)
		if err != nil {
			t.Fatalf("mcpConnect busy: %v", err)
		}
		var limited *apiclient.AgentError
		for i := 0; i < auth429Calls && limited == nil; i++ {
			if text, isErr := mcpCall(t, bcs, "kissops_whoami", nil); isErr {
				e := mcpToolError(t, text)
				limited = &e
			}
		}
		if limited == nil || limited.Status != http.StatusTooManyRequests || limited.Code != "rate_limited" || limited.RetryAfterSeconds < 1 {
			t.Errorf("after %d rapid calls: %+v, want a 429 rate_limited tool error with retry_after_seconds", auth429Calls, limited)
		}
	})
}
