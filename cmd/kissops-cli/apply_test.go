// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/apptest"
)

// shopYAML declares an uptime check on ${APP_URL} and a cron monitor.
const shopYAML = `project: shop
monitors:
  uptime:
    - name: website
      url: ${APP_URL}
  cron:
    - name: nightly-job
      every: 24h
      grace: 30m
`

// shopDir writes kissops.yaml and a .env setting APP_URL to s into a fresh
// directory, and returns the kissops.yaml path.
func shopDir(t *testing.T, s *testServer) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, ".env", "APP_URL="+s.url+"\n")
	return writeFile(t, dir, "kissops.yaml", shopYAML)
}

func TestApply_DotenvToStdout(t *testing.T) {
	s := newTestServer(t)
	file := shopDir(t, s)

	out := runCLI(s.env(t), "", "apply", "-f", file)
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	env := parseDotenv(t, out.stdout)
	dsn := env["KISSOPS_DSN"]
	if len(env) != 1 || dsn == "" {
		t.Fatalf("stdout = %q, want only KISSOPS_DSN=…", out.stdout)
	}
	if want := "http://" + dsnToken(t, dsn) + "@" + strings.TrimPrefix(s.url, "http://") + "/"; !strings.HasPrefix(dsn, want) {
		t.Errorf("KISSOPS_DSN does not point at the server")
	}
	for _, want := range []string{`+ project "shop"`, `+ monitor cron "nightly-job" (every 24h, grace 30m)`, "Plan: "} {
		if !strings.Contains(out.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, out.stderr)
		}
	}
	if strings.Contains(out.stderr, dsnToken(t, dsn)) {
		t.Errorf("stderr holds the ingest token")
	}
	if strings.Contains(out.stderr, "[y/N]") || strings.Contains(out.stderr, "Next steps") {
		t.Errorf("a run without a terminal asked or printed next steps:\n%s", out.stderr)
	}

	again := runCLI(s.env(t), "", "apply", "-f", file)
	if again.code != 0 || again.stdout != out.stdout {
		t.Errorf("second apply: exit %d, stdout changed: %v", again.code, again.stdout != out.stdout)
	}
	if !strings.Contains(again.stderr, "No changes.") {
		t.Errorf("second apply stderr lacks No changes.:\n%s", again.stderr)
	}
}

func TestApply_OutUpsertsFile(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", shopYAML)
	envPath := writeFile(t, dir, ".env", "# app settings\nAPP_URL="+s.url+"\nKISSOPS_DSN=stale\nDEBUG=1\n")

	out := runCLI(s.env(t), "", "apply", "-f", file, "--out", envPath)
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if out.stdout != "" {
		t.Errorf("stdout = %q, want nothing with --out", out.stdout)
	}
	if want := "wrote 1 key to " + envPath + "\n"; !strings.Contains(out.stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, out.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(readFile(t, envPath), "\n"), "\n")
	if len(lines) != 4 || lines[0] != "# app settings" || lines[1] != "APP_URL="+s.url ||
		!strings.HasPrefix(lines[2], "KISSOPS_DSN=http://") || lines[3] != "DEBUG=1" {
		t.Errorf(".env lines = %q, want the comment, APP_URL, the new KISSOPS_DSN in place and DEBUG", lines)
	}
	if info, err := os.Stat(envPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf(".env mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}

	// KISSOPS_DSN does not change across applies: a dotenv run prints the same.
	again := runCLI(s.env(t), "", "apply", "-f", file)
	if again.code != 0 || again.stdout != lines[2]+"\n" {
		t.Errorf("second apply: exit %d, and stdout differs from the KISSOPS_DSN line in .env", again.code)
	}
}

func TestApply_GitHubModeMasksAndWritesEnvFile(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	writeFile(t, dir, ".env", "APP_URL="+s.url+"\n")
	file := writeFile(t, dir, "kissops.yaml", shopYAML+"alerts:\n  routing_keys: [ci]\n")
	env := s.env(t)
	env["GITHUB_ACTIONS"] = "true"
	env["GITHUB_ENV"] = filepath.Join(dir, "github_env")
	env["GITHUB_STEP_SUMMARY"] = filepath.Join(dir, "summary.md")

	out := runCLI(env, "y\n", "apply", "-f", file)
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	ghEnv := parseDotenv(t, readFile(t, env["GITHUB_ENV"]))
	dsn, rk := ghEnv["KISSOPS_DSN"], ghEnv["KISSOPS_ALERT_ROUTING_KEY_CI"]
	if len(ghEnv) != 2 || dsn == "" || rk == "" {
		t.Fatalf("GITHUB_ENV has %d variables, want KISSOPS_DSN and KISSOPS_ALERT_ROUTING_KEY_CI", len(ghEnv))
	}
	secrets := map[string]string{"KISSOPS_DSN": dsn, "the ingest token": dsnToken(t, dsn), "the routing key": rk}
	for _, line := range strings.Split(strings.TrimSuffix(out.stdout, "\n"), "\n") {
		if !strings.HasPrefix(line, "::add-mask::") {
			t.Errorf("stdout has a line that is not a mask")
		}
	}
	if strings.Contains(out.stdout, "KISSOPS_DSN=") {
		t.Errorf("stdout holds KISSOPS_DSN=")
	}
	summary := readFile(t, env["GITHUB_STEP_SUMMARY"])
	if !strings.Contains(summary, "### kissops-cli apply — shop") {
		t.Errorf("summary lacks its heading:\n%s", summary)
	}
	for what, secret := range secrets {
		if !strings.Contains(out.stdout, "::add-mask::"+secret+"\n") {
			t.Errorf("stdout does not mask %s", what)
		}
		if strings.Contains(summary, secret) {
			t.Errorf("the step summary holds %s", what)
		}
		if strings.Contains(out.stderr, secret) {
			t.Errorf("stderr holds %s", what)
		}
	}
	if strings.Contains(out.stderr, "[y/N]") {
		t.Errorf("github mode asked for confirmation")
	}

	t.Run("without a summary file", func(t *testing.T) {
		env := s.env(t)
		env["GITHUB_ACTIONS"] = "true"
		env["GITHUB_ENV"] = filepath.Join(t.TempDir(), "github_env")
		out := runCLI(env, "", "apply", "-f", file)
		if out.code != 0 {
			t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
		}
		if got := parseDotenv(t, readFile(t, env["GITHUB_ENV"]))["KISSOPS_DSN"]; got != dsn {
			t.Errorf("GITHUB_ENV KISSOPS_DSN differs from the first run")
		}
	})
	t.Run("GITHUB_ENV unset fails before any change", func(t *testing.T) {
		env := s.env(t)
		env["GITHUB_ACTIONS"] = "true"
		other := writeFile(t, t.TempDir(), "kissops.yaml", "project: other\n")
		out := runCLI(env, "", "apply", "-f", other)
		if out.code != 1 || !strings.Contains(out.stderr, "GITHUB_ENV") {
			t.Errorf("exit %d, want 1 naming GITHUB_ENV\nstderr:\n%s", out.code, out.stderr)
		}
		if slices.Contains(s.projectSlugs(t), "other") {
			t.Errorf("project other was created")
		}
	})
	t.Run("--output dotenv overrides GITHUB_ACTIONS", func(t *testing.T) {
		env := s.env(t)
		env["GITHUB_ACTIONS"] = "true"
		out := runCLI(env, "", "apply", "-f", file, "--output", "dotenv")
		if out.code != 0 || parseDotenv(t, out.stdout)["KISSOPS_DSN"] != dsn {
			t.Errorf("exit %d, want 0 and KISSOPS_DSN on stdout\nstderr:\n%s", out.code, out.stderr)
		}
	})
}

func TestApply_DetailedExitCodeReturns2(t *testing.T) {
	s := newTestServer(t)
	file := shopDir(t, s)
	env := s.env(t)

	if out := runCLI(env, "", "apply", "-f", file, "--dry-run", "--detailed-exitcode"); out.code != 2 {
		t.Fatalf("dry run of a new project: exit %d, want 2\nstderr:\n%s", out.code, out.stderr)
	}
	if slices.Contains(s.projectSlugs(t), "shop") {
		t.Fatalf("the dry run created the project")
	}
	if out := runCLI(env, "", "apply", "-f", file); out.code != 0 {
		t.Fatalf("apply: exit %d\nstderr:\n%s", out.code, out.stderr)
	}
	clean := runCLI(env, "", "apply", "-f", file, "--dry-run", "--detailed-exitcode")
	if clean.code != 0 {
		t.Errorf("dry run with nothing pending: exit %d, want 0\nstderr:\n%s", clean.code, clean.stderr)
	}
	if parseDotenv(t, clean.stdout)["KISSOPS_DSN"] == "" {
		t.Errorf("a dry run of an existing project prints its KISSOPS_DSN; stdout is empty")
	}

	changed := writeFile(t, filepath.Dir(file), "kissops.yaml", strings.Replace(shopYAML, "grace: 30m", "grace: 1h", 1))
	if out := runCLI(env, "", "apply", "-f", changed, "--dry-run"); out.code != 0 {
		t.Errorf("pending changes without --detailed-exitcode: exit %d, want 0", out.code)
	}
	if out := runCLI(env, "", "apply", "-f", changed, "--dry-run", "--detailed-exitcode"); out.code != 2 {
		t.Errorf("pending update: exit %d, want 2", out.code)
	}

	bad := s.env(t)
	bad["KISSOPS_TOKEN"] = "kops_wrong"
	if out := runCLI(bad, "", "apply", "-f", changed, "--dry-run", "--detailed-exitcode"); out.code != 1 {
		t.Errorf("a failing dry run: exit %d, want 1", out.code)
	}
	if out := runCLI(env, "", "apply", "-f", changed, "--detailed-exitcode"); out.code != 1 || !strings.Contains(out.stderr, "--dry-run") {
		t.Errorf("--detailed-exitcode without --dry-run: exit %d, want 1 asking for --dry-run\nstderr:\n%s", out.code, out.stderr)
	}
	if out := runCLI(env, "", "apply", "-f", changed, "--dry-run", "--detailed-exitcode"); out.code != 2 {
		t.Errorf("after the refused apply: exit %d, want 2 (the update must still be pending)", out.code)
	}
}

func TestApply_DryRunOfNewProjectWritesNoEnv(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", "project: shop\n")
	outPath := filepath.Join(dir, "app.env")
	ghEnvPath := filepath.Join(dir, "github_env")
	summaryPath := filepath.Join(dir, "summary.md")

	for name, tc := range map[string]struct {
		extra map[string]string
		args  []string
	}{
		"dotenv":            {nil, nil},
		"dotenv out":        {nil, []string{"--out", outPath}},
		"github":            {map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_ENV": ghEnvPath, "GITHUB_STEP_SUMMARY": summaryPath}, nil},
		"github no summary": {map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_ENV": ghEnvPath}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			env := s.env(t)
			for k, v := range tc.extra {
				env[k] = v
			}
			out := runCLI(env, "", append([]string{"apply", "-f", file, "--dry-run"}, tc.args...)...)
			if out.code != 0 {
				t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
			}
			if out.stdout != "" {
				t.Errorf("stdout = %q, want nothing", out.stdout)
			}
			if !strings.Contains(out.stderr, "no environment was written") {
				t.Errorf("stderr lacks the note:\n%s", out.stderr)
			}
		})
	}
	for _, path := range []string{outPath, ghEnvPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s was written (%v)", filepath.Base(path), err)
		}
	}
	// The plan still reaches the job summary: a project's first pull request
	// plans it before it exists.
	summary := readFile(t, summaryPath)
	for _, want := range []string{"### kissops-cli apply — shop\n", "| + | project | shop |"} {
		if !strings.Contains(summary, want) {
			t.Errorf("the step summary lacks %q:\n%s", want, summary)
		}
	}
}

func TestApply_NoPromptWithoutTTY(t *testing.T) {
	s := newTestServer(t)
	file := shopDir(t, s)

	// "n" would decline the prompt: it must not be asked.
	out := runCLI(s.env(t), "n\n", "apply", "-f", file)
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if strings.Contains(out.stderr, "[y/N]") {
		t.Errorf("asked for confirmation without a terminal:\n%s", out.stderr)
	}
	if !slices.Contains(s.projectSlugs(t), "shop") {
		t.Errorf("the project was not created")
	}
}

func TestApply_PromptsInTerminal(t *testing.T) {
	s := newTestServer(t)
	file := shopDir(t, s)

	c, stdout, stderr := testCLI(s.env(t), "n\n")
	c.interactive = true
	if code := c.dispatch([]string{"apply", "-f", file}); code != 1 {
		t.Errorf("declined: exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "Apply these changes? [y/N] ") {
		t.Errorf("stderr lacks the question:\n%s", stderr)
	}
	if stdout.Len() != 0 || slices.Contains(s.projectSlugs(t), "shop") {
		t.Fatalf("a declined apply printed an env or created the project")
	}

	c, stdout, stderr = testCLI(s.env(t), "y\n")
	c.interactive = true
	if code := c.dispatch([]string{"apply", "-f", file}); code != 0 {
		t.Fatalf("accepted: exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if parseDotenv(t, stdout.String())["KISSOPS_DSN"] == "" {
		t.Errorf("stdout lacks KISSOPS_DSN")
	}
	for _, want := range []string{
		"Next steps",
		"Set KISSOPS_DSN in your application's environment",
		"KISSOPS_DSN is a server-side secret: never ship it in a browser or mobile bundle",
		`curl -fsS "${KISSOPS_DSN%/*}/v1/ping/nightly-job"`,
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}

	// With changes pending, neither --dry-run nor --yes asks.
	changed := writeFile(t, filepath.Dir(file), "kissops.yaml", strings.Replace(shopYAML, "grace: 30m", "grace: 1h", 1))
	for _, flag := range []string{"--dry-run", "--yes"} {
		c, _, stderr := testCLI(s.env(t), "n\n")
		c.interactive = true
		if code := c.dispatch([]string{"apply", "-f", changed, flag}); code != 0 {
			t.Errorf("%s: exit %d, want 0\nstderr:\n%s", flag, code, stderr)
		}
		if strings.Contains(stderr.String(), "[y/N]") {
			t.Errorf("%s asked for confirmation", flag)
		}
	}
}

func TestApply_MissingVarsListedWithDotenvPrecedence(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", `project: shop
monitors:
  uptime:
    - name: website
      url: ${APP_URL}
    - name: api
      url: ${API_URL}
    - name: docs
      url: ${DOCS_URL}
`)
	envPath := writeFile(t, dir, ".env", "APP_URL=https://dotenv.example.com\n")
	env := s.env(t)
	env["APP_URL"] = "https://shell.example.com"

	out := runCLI(env, "", "apply", "-f", file, "--dry-run")
	if out.code != 1 {
		t.Fatalf("exit %d, want 1\nstderr:\n%s", out.code, out.stderr)
	}
	for _, want := range []string{"API_URL, DOCS_URL", "shell", envPath} {
		if !strings.Contains(out.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, out.stderr)
		}
	}
	if strings.Contains(out.stderr, "APP_URL") {
		t.Errorf("APP_URL is set and must not be listed:\n%s", out.stderr)
	}

	// The shell wins over .env, which fills in the rest.
	writeFile(t, dir, ".env", "APP_URL=https://dotenv.example.com\nAPI_URL=https://api.example.com\nDOCS_URL=https://docs.example.com\n")
	out = runCLI(env, "", "apply", "-f", file, "--dry-run")
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if !strings.Contains(out.stderr, "url https://shell.example.com") || strings.Contains(out.stderr, "dotenv.example.com") ||
		!strings.Contains(out.stderr, "url https://api.example.com") {
		t.Errorf("the plan does not use the shell's APP_URL and .env's API_URL:\n%s", out.stderr)
	}

	// --env-file replaces .env; a missing one is an error.
	other := writeFile(t, t.TempDir(), "vars.env", "API_URL=https://other.example.com\nDOCS_URL=https://docs.example.com\n")
	if out := runCLI(env, "", "apply", "-f", file, "--dry-run", "--env-file", other); out.code != 0 || !strings.Contains(out.stderr, "url https://other.example.com") {
		t.Errorf("--env-file: exit %d\nstderr:\n%s", out.code, out.stderr)
	}
	if out := runCLI(env, "", "apply", "-f", file, "--dry-run", "--env-file", filepath.Join(dir, "nope.env")); out.code != 1 {
		t.Errorf("missing --env-file: exit %d, want 1", out.code)
	}
}

func TestApply_PartialFailureStillWritesEnv(t *testing.T) {
	a := apptest.New(t)
	s := serve(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/monitors" {
			http.Error(w, `{"error":"injected failure"}`, http.StatusInternalServerError)
			return
		}
		a.Srv.Handler.ServeHTTP(w, r)
	}))
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", shopYAML)
	envPath := writeFile(t, dir, ".env", "APP_URL="+s.url+"\n")

	out := runCLI(s.env(t), "", "apply", "-f", file, "--out", envPath)
	if out.code != 1 || !strings.Contains(out.stderr, "injected failure") {
		t.Fatalf("exit %d, want 1 with the error\nstderr:\n%s", out.code, out.stderr)
	}
	dsn := parseDotenv(t, readFile(t, envPath))["KISSOPS_DSN"]
	if dsn == "" {
		t.Fatalf("the new project's KISSOPS_DSN was not written to .env")
	}
	ctx := context.Background()
	projects, err := s.client().ListProjects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(projects, func(p apiclient.Project) bool { return p.Slug == "shop" })
	if i < 0 {
		t.Fatalf("project shop was not created")
	}
	_, tokens, err := s.client().GetProject(ctx, projects[i].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(tokens, func(tk apiclient.Token) bool { return tk.Token == dsnToken(t, dsn) && tk.RevokedAt == nil }) {
		t.Errorf("KISSOPS_DSN in .env does not hold the project's active ingest token")
	}
}

func TestResolveIngestURL_Precedence(t *testing.T) {
	for _, tc := range []struct{ name, flag, env, host, want string }{
		{"flag first", "https://flag.example.com", "https://env.example.com", "https://host.example.com", "https://flag.example.com"},
		{"then KISSOPS_INGEST_URL", "", "https://env.example.com", "https://host.example.com", "https://env.example.com"},
		{"then the host", "", "", "https://host.example.com", "https://host.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string {
				if k == "KISSOPS_INGEST_URL" {
					return tc.env
				}
				return ""
			}
			if got := resolveIngestURL(tc.flag, getenv, tc.host); got != tc.want {
				t.Errorf("resolveIngestURL = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("the DSN uses it", func(t *testing.T) {
		s := newTestServer(t)
		file := shopDir(t, s)
		env := s.env(t)
		env["KISSOPS_INGEST_URL"] = "https://ingest.example.com/kissops"
		out := runCLI(env, "", "apply", "-f", file)
		if dsn := parseDotenv(t, out.stdout)["KISSOPS_DSN"]; !strings.HasPrefix(dsn, "https://"+dsnToken(t, dsn)+"@ingest.example.com/kissops/") {
			t.Errorf("KISSOPS_DSN ignores KISSOPS_INGEST_URL (exit %d)\nstderr:\n%s", out.code, out.stderr)
		}
		out = runCLI(env, "", "apply", "-f", file, "--ingest-url", "https://flag.example.com")
		if dsn := parseDotenv(t, out.stdout)["KISSOPS_DSN"]; !strings.HasPrefix(dsn, "https://"+dsnToken(t, dsn)+"@flag.example.com/") {
			t.Errorf("KISSOPS_DSN ignores --ingest-url (exit %d)\nstderr:\n%s", out.code, out.stderr)
		}
	})
}

// The public DSN does not inherit --ingest-url: that is the application's
// address, routinely private (a compose service name, a VPC host) and
// plain HTTP, which a browser on an https page cannot post to. It follows the
// API host instead, and --public-ingest-url when the public address is
// neither.
func TestApply_PublicDSNFollowsTheHostNotTheIngestURL(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", "project: shop\nbrowser:\n  origins: [https://app.example.com]\n")
	env := s.env(t)

	out := runCLI(env, "", "apply", "-f", file, "--ingest-url", "http://kissops:8080")
	vars := parseDotenv(t, out.stdout)
	if dsn := vars["KISSOPS_DSN"]; !strings.HasPrefix(dsn, "http://"+dsnToken(t, dsn)+"@kissops:8080/") {
		t.Errorf("KISSOPS_DSN = %q, want the private ingest URL (exit %d)\nstderr:\n%s", dsn, out.code, out.stderr)
	}
	pub := vars["KISSOPS_PUBLIC_DSN"]
	if want := s.url[len("http://"):]; !strings.HasPrefix(pub, "http://"+dsnToken(t, pub)+"@"+want+"/") {
		t.Errorf("KISSOPS_PUBLIC_DSN = %q, want the host %s (exit %d)\nstderr:\n%s", pub, s.url, out.code, out.stderr)
	}

	out = runCLI(env, "", "apply", "-f", file, "--ingest-url", "http://kissops:8080", "--public-ingest-url", "https://errors.example.com")
	pub = parseDotenv(t, out.stdout)["KISSOPS_PUBLIC_DSN"]
	if !strings.HasPrefix(pub, "https://"+dsnToken(t, pub)+"@errors.example.com/") {
		t.Errorf("KISSOPS_PUBLIC_DSN ignores --public-ingest-url: %q (exit %d)\nstderr:\n%s", pub, out.code, out.stderr)
	}
}
