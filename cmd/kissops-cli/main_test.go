// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
)

// output is what one run of the CLI left behind.
type output struct {
	code           int
	stdout, stderr string
}

// runCLI runs the CLI as main does, with env as its environment and stdin,
// never a terminal, as its standard input.
func runCLI(env map[string]string, stdin string, args ...string) output {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr, func(k string) string { return env[k] })
	return output{code, stdout.String(), stderr.String()}
}

// testCLI returns the cli run builds, for the tests that set what run cannot:
// a terminal, or answers to the email and password prompts.
func testCLI(env map[string]string, stdin string) (*cli, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	c := newCLI(strings.NewReader(stdin), &stdout, &stderr, func(k string) string { return env[k] })
	return c, &stdout, &stderr
}

// fixedPrompter answers the email and password prompts.
func fixedPrompter(email, password string) *prompter {
	return &prompter{
		email:    func() (string, error) { return email, nil },
		password: func() (string, error) { return password, nil },
	}
}

// testServer is a real KissOPS server on a real listener, the way the CLI
// reaches one, and an API key of its org "self".
type testServer struct {
	a   *apptest.App
	url string
	key string
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	a := apptest.New(t)
	return serve(t, a, a.Srv.Handler)
}

// serve listens with h, a's handler or a wrapper of it.
func serve(t *testing.T, a *apptest.App, h http.Handler) *testServer {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	key, err := app.CreateAPIKey(a.OrgCtx("self"), a.C.Meta, "self", "ci")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	return &testServer{a: a, url: srv.URL, key: key}
}

// recordingServer is a testServer that records each request as "METHOD /path".
func recordingServer(t *testing.T) (*testServer, func() []string) {
	t.Helper()
	a := apptest.New(t)
	var mu sync.Mutex
	var calls []string
	s := serve(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		a.Srv.Handler.ServeHTTP(w, r)
	}))
	return s, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
}

// env is an environment with a fresh HOME that reaches s with its API key.
func (s *testServer) env(t *testing.T) map[string]string {
	return map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": s.url, "KISSOPS_TOKEN": s.key}
}

// admin answers the prompts as s's bootstrap admin, an owner.
func (s *testServer) admin() *prompter {
	return fixedPrompter(s.a.C.Cfg.InitAdminEmail, s.a.C.Cfg.InitAdminPass)
}

func (s *testServer) client() *apiclient.Client { return apiclient.New(s.url, s.key) }

func (s *testServer) projectSlugs(t *testing.T) []string {
	t.Helper()
	projects, err := s.client().ListProjects(context.Background())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	var slugs []string
	for _, p := range projects {
		slugs = append(slugs, p.Slug)
	}
	return slugs
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// parseDotenv reads KEY=VALUE lines, and fails the test on any other line.
func parseDotenv(t *testing.T, text string) map[string]string {
	t.Helper()
	vars := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%q is not a KEY=VALUE line", line)
		}
		vars[k] = v
	}
	return vars
}

// dsnToken returns the ingest token of a KISSOPS_DSN.
func dsnToken(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil || u.User.Username() == "" {
		t.Fatalf("KISSOPS_DSN %q holds no token", dsn)
	}
	return u.User.Username()
}

func TestUsage_ListsEveryCommand(t *testing.T) {
	out := runCLI(nil, "", "--help")
	if out.code != 0 {
		t.Fatalf("kissops --help: exit %d, want 0", out.code)
	}
	for _, cmd := range []string{"kissops-cli init", "kissops-cli validate", "kissops-cli apply", "kissops-cli export", "kissops-cli login", "kissops-cli apikey", "kissops-cli agent-key", "kissops-cli schema", "kissops-cli mcp"} {
		if !strings.Contains(out.stdout, cmd) {
			t.Errorf("usage does not list %q:\n%s", cmd, out.stdout)
		}
	}

	// Usage errors exit 1: 2 means changes pending, and a typo must not pass for drift.
	for _, args := range [][]string{nil, {"aply"}, {"apply", "--dry-run", "--detailed-exitcode", "--no-such-flag"}, {"schema", "extra"}} {
		out := runCLI(map[string]string{"HOME": t.TempDir()}, "", args...)
		if out.code != 1 {
			t.Errorf("kissops %s: exit %d, want 1\nstderr:\n%s", strings.Join(args, " "), out.code, out.stderr)
		}
	}
	out = runCLI(map[string]string{"HOME": t.TempDir()}, "", "apply", "--no-such-flag")
	if n := strings.Count(out.stderr, "flag provided but not defined"); n != 1 {
		t.Errorf("the bad flag is reported %d times, want once:\n%s", n, out.stderr)
	}
}
