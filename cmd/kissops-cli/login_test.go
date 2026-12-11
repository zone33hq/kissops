// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/domain"
)

func readConfig(t *testing.T, home string) fileConfig {
	t.Helper()
	path := filepath.Join(home, ".kissops", "config.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %v, want 0600", info.Mode().Perm())
	}
	var fc fileConfig
	if err := json.Unmarshal([]byte(readFile(t, path)), &fc); err != nil {
		t.Fatalf("config: %v", err)
	}
	return fc
}

func TestLogin_WithTokenSavesConfig(t *testing.T) {
	home := t.TempDir()
	env := map[string]string{"HOME": home}
	// An existing config readable by others is replaced by a 0600 one.
	if err := os.MkdirAll(filepath.Join(home, ".kissops"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".kissops"), "config.json", `{"host":"https://old.example.com","token":"kops_old"}`)

	out := runCLI(env, "", "login", "--host", "https://kissops.example.com", "--token", "kops_saved")
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if got := readConfig(t, home); got != (fileConfig{Host: "https://kissops.example.com", Token: "kops_saved"}) {
		t.Errorf("config = %+v", got)
	}
	if strings.Contains(out.stdout+out.stderr, "kops_saved") {
		t.Errorf("login printed the API key")
	}
	c, _, _ := testCLI(env, "")
	if host, token := c.resolve("", ""); host != "https://kissops.example.com" || token != "kops_saved" {
		t.Errorf("resolve = %q, %q, want the saved host and key", host, token)
	}

	// The saved host is enough; without any host, login is refused.
	if out := runCLI(env, "", "login", "--token", "kops_next"); out.code != 0 || readConfig(t, home).Token != "kops_next" {
		t.Errorf("login --token with a saved host: exit %d\nstderr:\n%s", out.code, out.stderr)
	}
	if out := runCLI(map[string]string{"HOME": t.TempDir()}, "", "login", "--token", "kops_x"); out.code != 1 || !strings.Contains(out.stderr, "--host") {
		t.Errorf("login without a host: exit %d, want 1 asking for --host\nstderr:\n%s", out.code, out.stderr)
	}
}

func TestLogin_NonTTYWithoutTokenFails(t *testing.T) {
	home := t.TempDir()
	out := runCLI(map[string]string{"HOME": home}, "admin@example.com\nhunter2\n", "login", "--host", "https://kissops.example.com")
	if out.code != 1 || !strings.Contains(out.stderr, "--token") {
		t.Errorf("exit %d, want 1 suggesting --token\nstderr:\n%s", out.code, out.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, ".kissops", "config.json")); !os.IsNotExist(err) {
		t.Errorf("a config was written (%v)", err)
	}
}

func TestLoginFlow_MintsKeyNoPasswordStored(t *testing.T) {
	s, calls := recordingServer(t)
	home := t.TempDir()
	password := s.a.C.Cfg.InitAdminPass
	c, stdout, stderr := testCLI(map[string]string{"HOME": home}, "")
	c.ask = s.admin()

	if code := c.dispatch([]string{"login", "--host", s.url}); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if raw := readFile(t, filepath.Join(home, ".kissops", "config.json")); strings.Contains(raw, password) {
		t.Fatalf("the config holds the password")
	}
	cfg := readConfig(t, home)
	if cfg.Host != s.url || !strings.HasPrefix(cfg.Token, "kops_") {
		t.Fatalf("config = host %q, token with prefix %q; want the server and a kops_ key", cfg.Host, cfg.Token[:min(5, len(cfg.Token))])
	}
	if text := stdout.String() + stderr.String(); strings.Contains(text, password) || strings.Contains(text, cfg.Token) {
		t.Errorf("login printed the password or the key")
	}
	if want := []string{"POST /api/v1/auth/login", "POST /api/v1/apikeys", "POST /api/v1/auth/logout"}; !slices.Equal(calls(), want) {
		t.Errorf("requests = %q, want %q", calls(), want)
	}

	ctx := context.Background()
	if _, err := apiclient.New(s.url, cfg.Token).ListProjects(ctx); err != nil {
		t.Errorf("the saved key does not work: %v", err)
	}
	hostname, _ := os.Hostname()
	keys, err := s.a.C.Meta.ListAPIKeys(s.a.OrgCtx("self"), "self")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(keys, func(k domain.APIKey) bool { return k.Name == "cli-"+hostname })
	if i < 0 {
		t.Fatalf("no API key named cli-%s", hostname)
	}
	want := fmt.Sprintf("Logged in to %s. API key %q saved to ~/.kissops/config.json (revoke: kissops-cli apikey revoke %s)\n", s.url, "cli-"+hostname, keys[i].ID)
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr, want)
	}

	// --email is not asked for again.
	c, _, stderr = testCLI(map[string]string{"HOME": t.TempDir()}, "")
	c.ask = &prompter{
		email:    func() (string, error) { t.Error("asked for the email despite --email"); return "", nil },
		password: func() (string, error) { return password, nil },
	}
	if code := c.dispatch([]string{"login", "--host", s.url, "--email", s.a.C.Cfg.InitAdminEmail}); code != 0 {
		t.Errorf("login --email: exit %d\nstderr:\n%s", code, stderr)
	}
}

// Logging in again to the same host revokes the key the previous login saved,
// found by its prefix in the same session, so a machine keeps one working key.
// A saved key the server does not list, or one saved for another host, is left
// alone, and nothing is said about it.
func TestLoginFlow_RevokesTheKeySavedBefore(t *testing.T) {
	s, calls := recordingServer(t)
	home := t.TempDir()
	ctx := context.Background()
	login := func() (token, output string, requests []string) {
		t.Helper()
		before := len(calls())
		c, stdout, stderr := testCLI(map[string]string{"HOME": home}, "")
		c.ask = s.admin()
		if code := c.dispatch([]string{"login", "--host", s.url}); code != 0 {
			t.Fatalf("login: exit %d\nstderr:\n%s", code, stderr)
		}
		return readConfig(t, home).Token, stdout.String() + stderr.String(), calls()[before:]
	}
	works := func(token string) bool {
		_, err := apiclient.New(s.url, token).ListProjects(ctx)
		return err == nil
	}

	first, _, _ := login()
	keys, err := s.a.C.Meta.ListAPIKeys(s.a.OrgCtx("self"), "self")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(keys, func(k domain.APIKey) bool { return k.Prefix == first[:13] })
	if i < 0 {
		t.Fatal("no API key has the prefix of the saved key")
	}
	second, out, requests := login()
	wantRequests := []string{"POST /api/v1/auth/login", "POST /api/v1/apikeys", "GET /api/v1/apikeys", "DELETE /api/v1/apikeys/" + string(keys[i].ID), "POST /api/v1/auth/logout"}
	if !slices.Equal(requests, wantRequests) {
		t.Errorf("second login: requests = %q, want %q", requests, wantRequests)
	}
	if works(first) || !works(second) || !works(s.key) {
		t.Errorf("after the second login: first key works %v, second %v, the ci key %v; want false, true, true", works(first), works(second), works(s.key))
	}
	if !strings.Contains(out, "prefix "+first[:13]) || strings.Contains(out, first) || strings.Contains(out, second) {
		t.Errorf("second login: the output does not name the revoked key's prefix, or shows a key:\n%s", out)
	}

	for _, saved := range []fileConfig{
		{Host: s.url, Token: "kops_notakeyofthisserver_0000000000"},
		{Host: "https://other.example.com", Token: second},
	} {
		raw, err := json.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(home, ".kissops"), "config.json", string(raw))
		token, out, requests := login()
		wantRequests := []string{"POST /api/v1/auth/login", "POST /api/v1/apikeys", "GET /api/v1/apikeys", "POST /api/v1/auth/logout"}
		if saved.Host != s.url {
			wantRequests = []string{"POST /api/v1/auth/login", "POST /api/v1/apikeys", "POST /api/v1/auth/logout"}
		}
		if !slices.Equal(requests, wantRequests) {
			t.Errorf("saved %s key for %s: requests = %q, want %q", saved.Token[:13], saved.Host, requests, wantRequests)
		}
		if !works(second) || !works(token) {
			t.Errorf("saved %s key for %s: the second key works %v, the new one %v; want both", saved.Token[:13], saved.Host, works(second), works(token))
		}
		if strings.Contains(out, "saved before") || strings.Contains(out, saved.Token[:13]) {
			t.Errorf("saved %s key for %s: login spoke of a key it did not revoke:\n%s", saved.Token[:13], saved.Host, out)
		}
	}
}

// Login revokes only a key a previous login created, found as the one active
// key of the saved key's prefix (Ruling 31): a key saved with --token — a CI
// key copied from Settings, say — is not login's to revoke, and neither is a
// prefix two active keys share. Nothing is said about either.
func TestLoginFlow_KeepsKeysItDidNotCreate(t *testing.T) {
	s, calls := recordingServer(t)
	home := t.TempDir()
	ctx := context.Background()
	orgCtx := s.a.OrgCtx("self")
	login := func(step string) (token, output string) {
		t.Helper()
		before := len(calls())
		c, stdout, stderr := testCLI(map[string]string{"HOME": home}, "")
		c.ask = s.admin()
		if code := c.dispatch([]string{"login", "--host", s.url}); code != 0 {
			t.Fatalf("%s: login: exit %d\nstderr:\n%s", step, code, stderr)
		}
		want := []string{"POST /api/v1/auth/login", "POST /api/v1/apikeys", "GET /api/v1/apikeys", "POST /api/v1/auth/logout"}
		if got := calls()[before:]; !slices.Equal(got, want) {
			t.Errorf("%s: requests = %q, want %q (no DELETE)", step, got, want)
		}
		return readConfig(t, home).Token, stdout.String() + stderr.String()
	}
	works := func(token string) bool {
		_, err := apiclient.New(s.url, token).ListProjects(ctx)
		return err == nil
	}

	const ciKey = "kops_githubci_copied_from_settings_00"
	if err := s.a.C.Meta.CreateAPIKey(orgCtx, &domain.APIKey{
		ID: "ak_github_ci", OrgID: "self", Name: "github-ci", Prefix: ciKey[:13], Hash: domain.HashAPIKey(ciKey),
	}); err != nil {
		t.Fatalf("CreateAPIKey github-ci: %v", err)
	}
	if out := runCLI(map[string]string{"HOME": home}, "", "login", "--host", s.url, "--token", ciKey); out.code != 0 {
		t.Fatalf("login --token: exit %d\nstderr:\n%s", out.code, out.stderr)
	}
	cliKey, out := login("a github-ci key saved with --token")
	if !works(ciKey) || strings.Contains(out, "saved before") || strings.Contains(out, ciKey[:13]) {
		t.Errorf("a github-ci key saved with --token: it works %v, output:\n%s\nwant it working and nothing said about it", works(ciKey), out)
	}

	if err := s.a.C.Meta.CreateAPIKey(orgCtx, &domain.APIKey{
		ID: "ak_same_prefix", OrgID: "self", Name: "cli-other", Prefix: cliKey[:13], Hash: domain.HashAPIKey(cliKey + "-other"),
	}); err != nil {
		t.Fatalf("CreateAPIKey cli-other: %v", err)
	}
	_, out = login("a cli- key whose prefix another active key shares")
	if !works(cliKey) || strings.Contains(out, "saved before") || strings.Contains(out, cliKey[:13]) {
		t.Errorf("a cli- key whose prefix another active key shares: it works %v, output:\n%s\nwant it working and nothing said about it", works(cliKey), out)
	}
}

func TestAPIKeyCreate_PrintsOnlyTokenOnStdout(t *testing.T) {
	s, calls := recordingServer(t)
	// KISSOPS_TOKEN holds a kops_ key: apikey must log in instead of using it.
	c, stdout, stderr := testCLI(s.env(t), "")
	c.ask = s.admin()

	if code := c.dispatch([]string{"apikey", "create", "--name", "github-ci"}); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if !regexp.MustCompile(`^kops_[A-Za-z0-9_-]+\n$`).MatchString(stdout.String()) {
		t.Fatalf("stdout is not only a kops_ key and a newline (%d bytes)", stdout.Len())
	}
	token := strings.TrimSuffix(stdout.String(), "\n")
	if strings.Contains(stderr.String(), token) || strings.Contains(stderr.String(), s.a.C.Cfg.InitAdminPass) {
		t.Errorf("stderr holds the key or the password")
	}
	if !strings.Contains(stderr.String(), `"github-ci"`) || !strings.Contains(stderr.String(), "ak_") {
		t.Errorf("stderr lacks the key's name and id:\n%s", stderr)
	}
	if want := []string{"POST /api/v1/auth/login", "POST /api/v1/apikeys", "POST /api/v1/auth/logout"}; !slices.Equal(calls(), want) {
		t.Errorf("requests = %q, want %q", calls(), want)
	}
	if _, err := apiclient.New(s.url, token).ListProjects(context.Background()); err != nil {
		t.Errorf("the new key does not work: %v", err)
	}
}

func TestAPIKey_NonTTYFails(t *testing.T) {
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": "https://kissops.example.com", "KISSOPS_TOKEN": "kops_x"}
	for _, args := range [][]string{{"apikey", "create", "--name", "ci"}, {"apikey", "list"}, {"apikey", "revoke", "ak_x"}} {
		out := runCLI(env, "admin@example.com\nhunter2\n", args...)
		if out.code != 1 || out.stdout != "" || !strings.Contains(out.stderr, "needs an interactive terminal") {
			t.Errorf("kissops %s: exit %d, stdout %q, want 1 and the terminal error\nstderr:\n%s", strings.Join(args, " "), out.code, out.stdout, out.stderr)
		}
	}
}

func TestAPIKey_ListAndRevoke(t *testing.T) {
	s := newTestServer(t)

	c, stdout, stderr := testCLI(s.env(t), "")
	c.ask = s.admin()
	if code := c.dispatch([]string{"apikey", "list"}); code != 0 {
		t.Fatalf("list: exit %d\nstderr:\n%s", code, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if got := strings.Fields(lines[0]); !slices.Equal(got, []string{"ID", "NAME", "PREFIX", "CREATED", "LAST", "USED"}) {
		t.Errorf("header = %q", lines[0])
	}
	i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, " ci ") })
	if i < 1 || !strings.Contains(lines[i], s.key[:13]) || !strings.Contains(lines[i], "never") || strings.Contains(stdout.String(), s.key) {
		t.Fatalf("no row for key ci with its prefix and never used, or the full key is shown:\n%s", stdout)
	}
	id := strings.Fields(lines[i])[0]

	c, _, stderr = testCLI(s.env(t), "")
	c.ask = s.admin()
	if code := c.dispatch([]string{"apikey", "revoke", id, "--email", s.a.C.Cfg.InitAdminEmail}); code != 0 {
		t.Fatalf("revoke: exit %d\nstderr:\n%s", code, stderr)
	}
	if _, err := s.client().ListProjects(context.Background()); err == nil {
		t.Errorf("the revoked key still works")
	}
}

func TestAPIKey_ResponderGetsRoleMessage(t *testing.T) {
	s := newTestServer(t)
	s.a.CreateUser("responder@example.com", "responder-pass-123", domain.RoleResponder)

	for _, tc := range []struct {
		args     []string
		password string
		want     string
	}{
		{[]string{"login", "--host", s.url}, "responder-pass-123", "your role cannot create API keys — ask an owner or admin"},
		{[]string{"apikey", "create", "--name", "ci"}, "responder-pass-123", "your role cannot create API keys — ask an owner or admin"},
		{[]string{"apikey", "list"}, "responder-pass-123", "your role cannot list API keys — ask an owner or admin"},
		{[]string{"apikey", "revoke", "ak_x"}, "responder-pass-123", "your role cannot revoke API keys — ask an owner or admin"},
		{[]string{"apikey", "list"}, "wrong-password", "invalid email or password"},
	} {
		t.Run(strings.Join(tc.args[:2], " ")+" "+tc.password, func(t *testing.T) {
			env := s.env(t)
			c, stdout, stderr := testCLI(env, "")
			c.ask = fixedPrompter("responder@example.com", tc.password)
			if code := c.dispatch(tc.args); code != 1 || stdout.Len() != 0 {
				t.Errorf("exit %d, stdout %q; want 1 and nothing", code, stdout)
			}
			if !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), tc.password) {
				t.Errorf("stderr = %q, want %q and no password", stderr, tc.want)
			}
			if _, err := os.Stat(filepath.Join(env["HOME"], ".kissops", "config.json")); !os.IsNotExist(err) {
				t.Errorf("a config was written (%v)", err)
			}
		})
	}
}
