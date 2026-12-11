// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/domain"
)

var agentTokenLineRe = regexp.MustCompile(`^kagt_[A-Za-z0-9_-]{32}\n$`)

// agentWhoami calls the agent API with token and returns the HTTP status.
func agentWhoami(t *testing.T, s *testServer, token string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, s.url+"/api/v1/agent/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestAgentKeyCreate_AnyMemberPrintsOnlyTokenOnStdout(t *testing.T) {
	s, calls := recordingServer(t)
	seed := s.a.Seed()
	s.a.CreateUser("dev@example.com", "dev-pass-123456", domain.RoleResponder)
	// KISSOPS_TOKEN holds a kops_ key: agent-key must log in instead of using it.
	c, stdout, stderr := testCLI(s.env(t), "")
	c.ask = fixedPrompter("dev@example.com", "dev-pass-123456")

	args := []string{"agent-key", "create", "--name", "ci-shop", "--project", seed.ProjectSlug, "--signals", "errors,alerts,monitors", "--days", "90"}
	if code := c.dispatch(args); code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", code, stderr)
	}
	if !agentTokenLineRe.MatchString(stdout.String()) {
		t.Fatalf("stdout is not only a kagt_ key and a newline (%d bytes)", stdout.Len())
	}
	token := strings.TrimSuffix(stdout.String(), "\n")
	errOut := stderr.String()
	if strings.Contains(errOut, token) || strings.Contains(errOut, "dev-pass-123456") {
		t.Errorf("stderr holds the key or the password")
	}
	for _, want := range []string{`"ci-shop"`, "agk_", "read", "pseudonymize", "errors,alerts,monitors", seed.ProjectSlug,
		"claude mcp add kissops -e KISSOPS_HOST=" + s.url + " -e KISSOPS_AGENT_TOKEN=kagt_… -- kissops-cli mcp"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	if want := []string{"POST /api/v1/auth/login", "POST /api/v1/agent-keys", "POST /api/v1/auth/logout"}; !slices.Equal(calls(), want) {
		t.Errorf("requests = %q, want %q", calls(), want)
	}
	if code := agentWhoami(t, s, token); code != http.StatusOK {
		t.Errorf("the new key gets %d on whoami, want 200", code)
	}
}

func TestAgentKeyCreate_RefusalsAreExplained(t *testing.T) {
	s := newTestServer(t)
	seed := s.a.Seed()
	s.a.CreateUser("dev@example.com", "dev-pass-123456", domain.RoleResponder)
	for _, tc := range []struct {
		extra []string
		want  string
	}{
		{[]string{"--privacy", "raw"}, "raw needs admin or above"},
		{[]string{"--project", "nope"}, `unknown project "nope"`},
		{[]string{"--days", "45"}, "expiry must be 7, 30, 90 or 365 days"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			args := append([]string{"agent-key", "create", "--name", "ci", "--project", seed.ProjectSlug, "--signals", "errors"}, tc.extra...)
			c, stdout, stderr := testCLI(s.env(t), "")
			c.ask = fixedPrompter("dev@example.com", "dev-pass-123456")
			if code := c.dispatch(args); code != 1 || stdout.Len() != 0 {
				t.Errorf("exit %d, stdout %q; want 1 and nothing", code, stdout)
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr = %q, want %q", stderr, tc.want)
			}
		})
	}
	// Missing flags are refused before any password is asked.
	for flag, args := range map[string][]string{
		"--name":    {"agent-key", "create", "--project", seed.ProjectSlug, "--signals", "errors"},
		"--project": {"agent-key", "create", "--name", "ci", "--signals", "errors"},
		"--signals": {"agent-key", "create", "--name", "ci", "--project", seed.ProjectSlug},
	} {
		if out := runCLI(s.env(t), "", args...); out.code != 1 || !strings.Contains(out.stderr, flag+" is required") {
			t.Errorf("without %s: exit %d, stderr %q", flag, out.code, out.stderr)
		}
	}
}

func TestAgentKey_ListAndRevoke(t *testing.T) {
	s := newTestServer(t)
	seed := s.a.Seed()
	devID := s.a.CreateUser("dev@example.com", "dev-pass-123456", domain.RoleResponder)
	grant := domain.AgentGrant{ProjectIDs: []domain.ProjectID{seed.ProjectID}, Signals: []string{domain.SignalErrors},
		Access: domain.AgentAccessRead, Privacy: domain.AgentPrivacyPseudonymize}
	laptop := s.a.MintAgentKey(seed.OrgID, devID, "laptop", grant)
	ciOld := s.a.MintAgentKey(seed.OrgID, devID, "ci-shop", grant)
	s.a.MintAgentKey(seed.OrgID, devID, "ci-shop", grant)
	adminKey := s.a.MintAgentKey(seed.OrgID, seed.AdminID, "admin-ci", grant)
	adminEmail, adminPass := s.a.C.Cfg.InitAdminEmail, s.a.C.Cfg.InitAdminPass

	run := func(email, pass string, args ...string) (int, string, string) {
		c, stdout, stderr := testCLI(s.env(t), "")
		c.ask = fixedPrompter(email, pass)
		code := c.dispatch(append([]string{"agent-key"}, args...))
		return code, stdout.String(), stderr.String()
	}

	// A member lists their own keys.
	code, out, errOut := run("dev@example.com", "dev-pass-123456", "list")
	if code != 0 {
		t.Fatalf("list: exit %d\nstderr:\n%s", code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if got := strings.Fields(lines[0]); !slices.Equal(got, []string{"ID", "NAME", "OWNER", "PROJECTS", "SIGNALS", "ACCESS", "PRIVACY", "STATUS", "EXPIRES", "LAST", "USED"}) {
		t.Errorf("header = %q", lines[0])
	}
	if len(lines) != 4 || strings.Contains(out, "admin-ci") || !strings.Contains(out, "laptop") || !strings.Contains(out, "dev@example.com") || strings.Contains(out, laptop.Token) {
		t.Errorf("a responder lists exactly their three keys, without tokens:\n%s", out)
	}

	// A name two active keys share is refused, naming both ids.
	if code, _, errOut = run("dev@example.com", "dev-pass-123456", "revoke", "ci-shop"); code != 1 || !strings.Contains(errOut, "2 active keys are named") || !strings.Contains(errOut, string(ciOld.ID)) {
		t.Errorf("ambiguous name: exit %d\nstderr:\n%s", code, errOut)
	}
	// By name.
	if code, _, errOut = run("dev@example.com", "dev-pass-123456", "revoke", "laptop"); code != 0 {
		t.Fatalf("revoke laptop: exit %d\nstderr:\n%s", code, errOut)
	}
	if got := agentWhoami(t, s, laptop.Token); got != http.StatusUnauthorized {
		t.Errorf("revoked key gets %d, want 401", got)
	}
	// Another member's key is not the responder's to revoke.
	if code, _, errOut = run("dev@example.com", "dev-pass-123456", "revoke", string(adminKey.ID)); code != 1 || !strings.Contains(errOut, "no such agent key") {
		t.Errorf("revoke someone else's key: exit %d\nstderr:\n%s", code, errOut)
	}
	// An owner lists every key and revokes a member's by id.
	if code, out, _ = run(adminEmail, adminPass, "list"); code != 0 || !strings.Contains(out, "admin-ci") || !strings.Contains(out, "ci-shop") {
		t.Errorf("an owner lists every key:\n%s", out)
	}
	if code, _, errOut = run(adminEmail, adminPass, "revoke", string(ciOld.ID)); code != 0 {
		t.Fatalf("owner revokes a member's key: exit %d\nstderr:\n%s", code, errOut)
	}
	// With one active ci-shop left, the name is no longer ambiguous.
	if code, _, errOut = run("dev@example.com", "dev-pass-123456", "revoke", "ci-shop"); code != 0 {
		t.Errorf("revoke the remaining ci-shop: exit %d\nstderr:\n%s", code, errOut)
	}
}

func TestAgentKeyError_ForbiddenMessage(t *testing.T) {
	err := agentKeyError(&apiclient.StatusError{Code: http.StatusForbidden, Message: "nope"})
	if err == nil || err.Error() != "forbidden: check your role and active organization" {
		t.Errorf("agentKeyError(403) = %v, want %q", err, "forbidden: check your role and active organization")
	}
}

// TestAgentKey_RevokeByNamePrefersCallerOwnKey covers an owner or admin
// revoking by a name that also belongs to another member: the caller's own
// active key wins over the org-wide match instead of the request being
// refused as ambiguous, and the success line names the owner.
func TestAgentKey_RevokeByNamePrefersCallerOwnKey(t *testing.T) {
	s := newTestServer(t)
	seed := s.a.Seed()
	devID := s.a.CreateUser("dev@example.com", "dev-pass-123456", domain.RoleResponder)
	grant := domain.AgentGrant{ProjectIDs: []domain.ProjectID{seed.ProjectID}, Signals: []string{domain.SignalErrors},
		Access: domain.AgentAccessRead, Privacy: domain.AgentPrivacyPseudonymize}
	devKey := s.a.MintAgentKey(seed.OrgID, devID, "shared-name", grant)
	adminKey := s.a.MintAgentKey(seed.OrgID, seed.AdminID, "shared-name", grant)
	adminEmail, adminPass := s.a.C.Cfg.InitAdminEmail, s.a.C.Cfg.InitAdminPass

	c, _, stderr := testCLI(s.env(t), "")
	c.ask = fixedPrompter(adminEmail, adminPass)
	if code := c.dispatch([]string{"agent-key", "revoke", "shared-name"}); code != 0 {
		t.Fatalf("revoke shared-name as admin: exit %d\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr.String(), string(adminKey.ID)) || !strings.Contains(stderr.String(), adminEmail) {
		t.Errorf("stderr should name the admin's own key and owner: %s", stderr)
	}
	if got := agentWhoami(t, s, adminKey.Token); got != http.StatusUnauthorized {
		t.Errorf("the admin's own key should be revoked, got %d", got)
	}
	if got := agentWhoami(t, s, devKey.Token); got != http.StatusOK {
		t.Errorf("dev's key should be untouched, got %d", got)
	}
}

// TestAgentKey_RevokeByName_AmbiguityListsCreatedAndExpires covers the still
// genuinely ambiguous case (two of the caller's own active keys share a
// name): the refusal lists id, owner, created and expires for each match so
// rotation is clear.
func TestAgentKey_RevokeByName_AmbiguityListsCreatedAndExpires(t *testing.T) {
	s := newTestServer(t)
	seed := s.a.Seed()
	devID := s.a.CreateUser("dev@example.com", "dev-pass-123456", domain.RoleResponder)
	grant := domain.AgentGrant{ProjectIDs: []domain.ProjectID{seed.ProjectID}, Signals: []string{domain.SignalErrors},
		Access: domain.AgentAccessRead, Privacy: domain.AgentPrivacyPseudonymize}
	first := s.a.MintAgentKey(seed.OrgID, devID, "ci-shop", grant)
	second := s.a.MintAgentKey(seed.OrgID, devID, "ci-shop", grant)

	c, _, stderr := testCLI(s.env(t), "")
	c.ask = fixedPrompter("dev@example.com", "dev-pass-123456")
	if code := c.dispatch([]string{"agent-key", "revoke", "ci-shop"}); code != 1 {
		t.Fatalf("exit %d, want 1\nstderr:\n%s", code, stderr)
	}
	errOut := stderr.String()
	for _, want := range []string{string(first.ID), string(second.ID), "dev@example.com", "CREATED", "EXPIRES"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("ambiguity message lacks %q:\n%s", want, errOut)
		}
	}
}

// fakeAgentKeyServer is a minimal /api/v1/auth/{login,logout} +
// /api/v1/agent-keys server, real enough for withSession and
// apiclient.CreateAgentKey to round-trip against, that always mints
// agk_x with the given token so createAgentKey's own reaction to the
// token can be tested without a real key store.
func fakeAgentKeyServer(t *testing.T, token string) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"signed_cookie":"sess"}`)
	})
	mux.HandleFunc("POST /api/v1/agent-keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"agent_key":{"id":"agk_x","name":"ci","owner":"dev@example.com","projects":["shop"],`+
			`"signals":["errors"],"access":"read","privacy":"pseudonymize","status":"active",`+
			`"created_at":"2026-09-01T00:00:00Z","expires_at":"2026-10-01T00:00:00Z"},"token":%q}`, token)
	})
	mux.HandleFunc("POST /api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// failingWriter always fails: it stands in for a broken stdout (e.g. a
// closed pipe on the other end of `| gh secret set ...`).
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestAgentKeyCreate_StdoutWriteFailureWarnsAndExitsNonZero(t *testing.T) {
	host := fakeAgentKeyServer(t, "kagt_"+strings.Repeat("a", 32))
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": host}
	c, _, stderr := testCLI(env, "")
	c.ask = fixedPrompter("dev@example.com", "dev-pass-123456")
	c.stdout = failingWriter{}

	code := c.dispatch([]string{"agent-key", "create", "--name", "ci", "--project", "shop", "--signals", "errors"})
	if code == 0 {
		t.Fatal("want a non-zero exit when stdout cannot be written")
	}
	errOut := stderr.String()
	if !strings.Contains(errOut, "agk_x") || !strings.Contains(errOut, "was created but its token could not be written") ||
		!strings.Contains(errOut, "kissops-cli agent-key revoke agk_x") {
		t.Errorf("stderr should warn about the orphaned key: %s", errOut)
	}
}

func TestAgentKeyCreate_RejectsTokenWithoutKagtPrefix(t *testing.T) {
	host := fakeAgentKeyServer(t, "sk_not-an-agent-token")
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": host}
	c, stdout, stderr := testCLI(env, "")
	c.ask = fixedPrompter("dev@example.com", "dev-pass-123456")

	code := c.dispatch([]string{"agent-key", "create", "--name", "ci", "--project", "shop", "--signals", "errors"})
	if code == 0 {
		t.Fatal("want a non-zero exit for a token without the kagt_ prefix")
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should stay empty for a malformed token, got %q", stdout)
	}
	if !strings.Contains(stderr.String(), "agk_x") {
		t.Errorf("stderr should name the orphaned key agk_x: %s", stderr)
	}
}

func TestAgentKey_NonTTYFails(t *testing.T) {
	env := map[string]string{"HOME": t.TempDir(), "KISSOPS_HOST": "https://kissops.example.com"}
	for _, args := range [][]string{
		{"agent-key", "create", "--name", "ci", "--project", "shop", "--signals", "errors"},
		{"agent-key", "list"},
		{"agent-key", "revoke", "ci"},
	} {
		out := runCLI(env, "dev@example.com\nhunter2\n", args...)
		if out.code != 1 || out.stdout != "" || !strings.Contains(out.stderr, "needs an interactive terminal") {
			t.Errorf("kissops %s: exit %d, stdout %q, want 1 and the terminal error\nstderr:\n%s", strings.Join(args, " "), out.code, out.stdout, out.stderr)
		}
	}
}
