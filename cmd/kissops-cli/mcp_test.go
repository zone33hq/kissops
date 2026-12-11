// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/domain"
)

// mcpAgentKey mints a read, pseudonymized agent key on s's seed project.
func mcpAgentKey(t *testing.T, s *testServer, name string, signals ...string) string {
	t.Helper()
	seed := s.a.Seed()
	return s.a.MintAgentKey(seed.OrgID, seed.AdminID, name, domain.AgentGrant{
		ProjectIDs: []domain.ProjectID{seed.ProjectID}, Signals: signals,
		Access: domain.AgentAccessRead, Privacy: domain.AgentPrivacyPseudonymize,
	}).Token
}

// writeMCPConfig writes home/.kissops/config.json.
func writeMCPConfig(t *testing.T, home string, fc fileConfig) {
	t.Helper()
	dir := filepath.Join(home, ".kissops")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(fc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMCP_RefusesAnAdminKey(t *testing.T) {
	s, calls := recordingServer(t)
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": s.url, "KISSOPS_AGENT_TOKEN": s.key}
	out := runCLI(env, "", "mcp")
	want := "kissops-cli: admin key; create an agent key: Settings → Agents or `kissops-cli agent-key create`\n"
	if out.code != 1 || out.stderr != want {
		t.Errorf("exit %d, stderr %q; want 1 and %q", out.code, out.stderr, want)
	}
	if out.stdout != "" {
		t.Errorf("stdout is the MCP channel and must stay empty: %q", out.stdout)
	}
	if got := calls(); len(got) != 0 {
		t.Errorf("the admin key reached the server: %v", got)
	}
}

// TestMCP_RefusesAnAdminKeyWithWhitespace pins I1: the exact reported bypass
// (KISSOPS_AGENT_TOKEN=" kops_<admin key>", the raw prefix check missing the
// surrounding whitespace) must be refused before any request, the same as
// an unpadded admin key.
func TestMCP_RefusesAnAdminKeyWithWhitespace(t *testing.T) {
	s, calls := recordingServer(t)
	for _, padded := range []string{" " + s.key, "\t" + s.key, s.key + " \n"} {
		env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": s.url, "KISSOPS_AGENT_TOKEN": padded}
		out := runCLI(env, "", "mcp")
		want := "kissops-cli: admin key; create an agent key: Settings → Agents or `kissops-cli agent-key create`\n"
		if out.code != 1 || out.stderr != want {
			t.Errorf("token %q: exit %d, stderr %q; want 1 and %q", padded, out.code, out.stderr, want)
		}
		if out.stdout != "" {
			t.Errorf("token %q: stdout is the MCP channel and must stay empty: %q", padded, out.stdout)
		}
	}
	if got := calls(); len(got) != 0 {
		t.Errorf("a whitespace-padded admin key reached the server: %v", got)
	}
}

func TestMCP_TakesOnlyTheHostFromTheEnvironmentOrConfig(t *testing.T) {
	s, calls := recordingServer(t)
	home := t.TempDir()
	writeMCPConfig(t, home, fileConfig{Host: s.url, Token: s.key})

	// The saved kops_ key and KISSOPS_TOKEN are never used as the agent key.
	out := runCLI(map[string]string{"HOME": home, "KISSOPS_TOKEN": s.key}, "", "mcp")
	if out.code != 1 || !strings.Contains(out.stderr, "no agent key") {
		t.Errorf("exit %d, stderr %q; want 1 saying there is no agent key", out.code, out.stderr)
	}
	// No host anywhere.
	out = runCLI(map[string]string{"HOME": t.TempDir(), "KISSOPS_AGENT_TOKEN": "kagt_" + "TESTONLY000000000000000000000000"}, "", "mcp")
	if out.code != 1 || !strings.Contains(out.stderr, "no KissOPS host") {
		t.Errorf("exit %d, stderr %q; want 1 saying there is no host", out.code, out.stderr)
	}
	if got := calls(); len(got) != 0 {
		t.Errorf("a refused start reached the server: %v", got)
	}
}

// TestMCP_WhoamiFailureExitsCleanly pins Minor 11: an agent key the server
// does not recognize (never minted, or a garbage kagt_-shaped value) must
// exit 1 with an empty stdout (the MCP channel) and never echo the token
// itself to stderr, for a real 401 from a real server.
func TestMCP_WhoamiFailureExitsCleanly(t *testing.T) {
	s := newTestServer(t)
	const secret = "BOGUS00000000000000000000000000"
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": s.url, "KISSOPS_AGENT_TOKEN": "kagt_" + secret}
	out := runCLI(env, "", "mcp")
	if out.code != 1 {
		t.Errorf("exit %d, want 1\nstderr:\n%s", out.code, out.stderr)
	}
	if out.stdout != "" {
		t.Errorf("stdout is the MCP channel and must stay empty: %q", out.stdout)
	}
	if out.stderr == "" {
		t.Error("stderr is empty, want a message explaining the failure")
	}
	if strings.Contains(out.stderr, secret) {
		t.Errorf("the agent token leaked to stderr: %q", out.stderr)
	}
}

// TestMCP_ConnectionRefusedExitsCleanly pins Minor 11 for the other common
// startup failure: nothing listening at the configured host. Port 1 refuses
// the connection immediately and deterministically on every OS.
func TestMCP_ConnectionRefusedExitsCleanly(t *testing.T) {
	const secret = "TESTONLY000000000000000000000000"
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": "http://127.0.0.1:1", "KISSOPS_AGENT_TOKEN": "kagt_" + secret}
	out := runCLI(env, "", "mcp")
	if out.code != 1 {
		t.Errorf("exit %d, want 1\nstderr:\n%s", out.code, out.stderr)
	}
	if out.stdout != "" {
		t.Errorf("stdout is the MCP channel and must stay empty: %q", out.stdout)
	}
	if out.stderr == "" {
		t.Error("stderr is empty, want a message explaining the failure")
	}
	if strings.Contains(out.stderr, secret) {
		t.Errorf("the agent token leaked to stderr: %q", out.stderr)
	}
}

func TestMCP_ServesOverStdinAndStdout(t *testing.T) {
	s, calls := recordingServer(t)
	token := mcpAgentKey(t, s, "stdio", domain.SignalErrors, domain.SignalMonitors)
	home := t.TempDir()
	writeMCPConfig(t, home, fileConfig{Host: s.url, Token: s.key}) // the host comes from here; the key must not
	env := map[string]string{"HOME": home, "KISSOPS_AGENT_TOKEN": token}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		code := run([]string{"mcp"}, inR, outW, &stderr, func(k string) string { return env[k] })
		_ = outW.Close()
		done <- code
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "cli-test", Version: "1.0"}, nil).
		Connect(ctx, &mcp.IOTransport{Reader: outR, Writer: inW}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	for _, want := range []string{"kissops_errors_list", "kissops_monitors_list", "kissops_validate_config"} {
		if !slices.Contains(names, want) {
			t.Errorf("tools %v lack %s", names, want)
		}
	}
	if slices.Contains(names, "kissops_logs_search") {
		t.Errorf("tools %v list logs for a key without a log signal", names)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "kissops_whoami", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"name":"stdio"`) {
		t.Fatalf("kissops_whoami: err %v, result %+v", err, res)
	}

	_ = inW.Close() // end of stdin: kissops-cli mcp exits
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d, want 0\nstderr:\n%s", code, stderr.String())
		}
	case <-ctx.Done():
		t.Fatal("kissops-cli mcp did not exit at the end of stdin")
	}
	_ = cs.Close()
	for _, c := range calls() {
		if !strings.HasPrefix(c, "GET /api/v1/agent/") {
			t.Errorf("kissops-cli mcp called %s, outside the agent API", c)
		}
	}
}

func TestMCP_BinaryOverStdio(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the kissops binary")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain on PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "kissops-cli")
	if out, err := exec.CommandContext(ctx, goBin, "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	s := newTestServer(t)
	token := mcpAgentKey(t, s, "binary", domain.SignalMonitors)
	cmd := exec.CommandContext(ctx, bin, "mcp")
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "KISSOPS_HOST="+s.url, "KISSOPS_AGENT_TOKEN="+token, "KISSOPS_TOKEN=")
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "binary-test", Version: "1.0"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "kissops_status", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("kissops_status: err %v, result %+v", err, res)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, `"monitors"`) {
		t.Errorf("kissops_status = %s, want a monitors section", text)
	}
}
