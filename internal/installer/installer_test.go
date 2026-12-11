// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testBaseURL = "https://kissops.example.com"

func serve(t *testing.T, h *Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dl/install-agent.sh", h.ServeScript)
	mux.HandleFunc("GET /dl/install-agent.sh.sha256", h.ServeScript)
	mux.HandleFunc("GET /dl/install-cli.sh", h.ServeCLIInstallScript)
	mux.HandleFunc("GET /dl/install-cli.sh.sha256", h.ServeCLIInstallScript)
	mux.HandleFunc("GET /dl/{name}", h.ServeBinary)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestServeScript(t *testing.T) {
	h := New(t.TempDir(), testBaseURL)

	rec := serve(t, h, http.MethodGet, "/dl/install-agent.sh")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.HasPrefix(body, "#!/usr/bin/env bash") {
		t.Fatalf("not a shell script: %.60q", body)
	}
	// The pieces that make it defensible to pipe into a shell.
	for _, want := range []string{"--uninstall", "checksum mismatch", "sha256"} {
		if !strings.Contains(body, want) {
			t.Errorf("script no longer mentions %q — the installer's contract changed", want)
		}
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; a fixed installer must reach the next person immediately", got)
	}

	// The checksum has to match the bytes actually served, or `sha256sum -c`
	// fails for everyone.
	sum := serve(t, h, http.MethodGet, "/dl/install-agent.sh.sha256")
	raw := sha256.Sum256([]byte(body))
	want := hex.EncodeToString(raw[:])
	if !strings.HasPrefix(sum.Body.String(), want) {
		t.Fatalf("checksum %q does not match the served script (%s)", sum.Body.String(), want)
	}
	if !strings.HasSuffix(strings.TrimSpace(sum.Body.String()), "  install-agent.sh") {
		t.Errorf("checksum line is not in `sha256sum -c` format: %q", sum.Body.String())
	}
}

func TestServeBinary(t *testing.T) {
	dir := t.TempDir()
	content := []byte("\x7fELF not really")
	if err := os.WriteFile(filepath.Join(dir, "kissops-agent-linux-amd64"), content, 0o755); err != nil {
		t.Fatal(err)
	}
	h := New(dir, testBaseURL)

	rec := serve(t, h, http.MethodGet, "/dl/kissops-agent-linux-amd64")
	if rec.Code != http.StatusOK || rec.Body.String() != string(content) {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body.String())
	}

	sum := serve(t, h, http.MethodGet, "/dl/kissops-agent-linux-amd64.sha256")
	raw := sha256.Sum256(content)
	if !strings.HasPrefix(sum.Body.String(), hex.EncodeToString(raw[:])) {
		t.Fatalf("checksum %q does not match the binary", sum.Body.String())
	}
}

// A missing binary is the normal state of a from-source build, and the reader
// of the message is an installer script on someone else's machine. A bare 404
// tells them nothing they can act on.
func TestServeBinary_MissingExplainsItself(t *testing.T) {
	h := New(t.TempDir(), testBaseURL)
	rec := serve(t, h, http.MethodGet, "/dl/kissops-agent-linux-arm64")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "make agent-cross") {
		t.Errorf("message does not say how to fix it: %q", rec.Body.String())
	}
}

// The name comes off the URL, so it is attacker-controlled. An allow-list is
// the only version of this worth trusting.
func TestServeBinary_RejectsAnythingOffTheAllowList(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "secret"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := New(dir, testBaseURL)
	for _, name := range []string{
		"secret",
		"..%2f..%2fetc%2fpasswd",
		"kissops-agent-linux-amd64.bak",
		"",
	} {
		rec := serve(t, h, http.MethodGet, "/dl/"+name)
		if rec.Code == http.StatusOK {
			t.Errorf("%q was served: %q", name, rec.Body.String())
		}
	}
}

// The installer is read before it is run, and it must stay readable. This is a
// soft limit, not a rule of nature — but a script that has doubled in size is
// one nobody checks.
func TestScriptStaysShortEnoughToRead(t *testing.T) {
	if n := strings.Count(string(installScript), "\n"); n > 250 {
		t.Errorf("install.sh is %d lines; it is piped into a root shell and is "+
			"meant to be read first", n)
	}
}

// The four names CI runners and developer machines need are servable, and the
// binary that comes back is whatever is on disk for that name.
func TestServeCLIBinary_AllowsCLINames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"kissops-cli-linux-amd64", "kissops-cli-linux-arm64",
		"kissops-cli-darwin-amd64", "kissops-cli-darwin-arm64",
	} {
		content := []byte("cli-binary-" + name)
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o755); err != nil {
			t.Fatal(err)
		}
		h := New(dir, testBaseURL)
		rec := serve(t, h, http.MethodGet, "/dl/"+name)
		if rec.Code != http.StatusOK || rec.Body.String() != string(content) {
			t.Fatalf("%s: status %d, body %q", name, rec.Code, rec.Body.String())
		}
	}
}

// Names outside the allow-list are refused even when a file of that name sits
// in the directory: the old CLI names, and anything that is not a binary.
func TestServeBinary_RefusesUnlistedNames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"kissops-linux-amd64", "install.sh", "config.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := New(dir, testBaseURL)
	for _, name := range []string{"kissops-linux-amd64", "install.sh", "config.json", "..%2Fetc%2Fpasswd"} {
		if rec := serve(t, h, http.MethodGet, "/dl/"+name); rec.Code == http.StatusOK {
			t.Errorf("/dl/%s was served: %q", name, rec.Body.String())
		}
	}
}

// The checksum served for a CLI binary must match the bytes actually served —
// same contract as the agent binaries, same `sha256sum -c` format.
func TestServeCLIBinary_Sha256(t *testing.T) {
	dir := t.TempDir()
	content := []byte("cli-binary-content")
	if err := os.WriteFile(filepath.Join(dir, "kissops-cli-linux-amd64"), content, 0o755); err != nil {
		t.Fatal(err)
	}
	h := New(dir, testBaseURL)
	sum := serve(t, h, http.MethodGet, "/dl/kissops-cli-linux-amd64.sha256")
	raw := sha256.Sum256(content)
	want := hex.EncodeToString(raw[:])
	if !strings.HasPrefix(sum.Body.String(), want) {
		t.Fatalf("checksum %q does not match the binary (want %s)", sum.Body.String(), want)
	}
	if !strings.HasSuffix(strings.TrimSpace(sum.Body.String()), "kissops-cli-linux-amd64") {
		t.Errorf("checksum line is not in `sha256sum -c` format: %q", sum.Body.String())
	}
}

// A `curl | sh` one-liner has no way to learn its own host, so the server has
// to bake its public base URL into the script it serves. This is the one
// place the CLI installer differs from the agent one, which instead takes its
// URL from an env var the caller already has to set (the Hosts page prints
// it alongside a token).
func TestServeCLIInstallScript_SubstitutesBaseURLAndNames(t *testing.T) {
	h := New(t.TempDir(), testBaseURL)

	rec := serve(t, h, http.MethodGet, "/dl/install-cli.sh")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, testBaseURL) {
		t.Errorf("script does not contain the substituted base URL %q: %.200q", testBaseURL, body)
	}
	if strings.Contains(body, "__KISSOPS_BASE_URL__") {
		t.Errorf("placeholder was not substituted: %.200q", body)
	}
	// The four (os, arch) pairs the installer must be able to name.
	for _, want := range []string{"linux", "darwin", "amd64", "arm64", "kissops-"} {
		if !strings.Contains(body, want) {
			t.Errorf("script does not mention %q — cannot name all four release binaries", want)
		}
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; a fixed installer must reach the next person immediately", got)
	}

	// The .sha256 sibling must match the bytes actually served (post-
	// substitution), same as the agent installer.
	sum := serve(t, h, http.MethodGet, "/dl/install-cli.sh.sha256")
	raw := sha256.Sum256([]byte(body))
	want := hex.EncodeToString(raw[:])
	if !strings.HasPrefix(sum.Body.String(), want) {
		t.Fatalf("checksum %q does not match the served script (%s)", sum.Body.String(), want)
	}

	// A different instance gets a different script — proof the substitution
	// is per-request, not baked in at embed time.
	h2 := New(t.TempDir(), "https://other.example.com")
	rec2 := serve(t, h2, http.MethodGet, "/dl/install-cli.sh")
	if strings.Contains(rec2.Body.String(), testBaseURL) {
		t.Errorf("second instance's script still contains the first instance's base URL")
	}
	if !strings.Contains(rec2.Body.String(), "https://other.example.com") {
		t.Errorf("second instance's script does not contain its own base URL")
	}
}

// An instance that was never given a BASE_URL (empty, or its default
// http://localhost:8080 — the SQLite demo) bakes the host the request came in
// on into the CLI installer, or every machine would download from its own
// localhost. That host goes into a script piped to sh, so it is used only when
// it is a plain http(s)://host[:port]; a configured BASE_URL always wins.
func TestServeCLIInstallScript_DerivesTheDefaultBaseURLFromTheRequest(t *testing.T) {
	get := func(h *Handler, path, host, proto string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = host
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		h.ServeCLIInstallScript(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (Host %q): status %d", path, host, rec.Code)
		}
		return rec.Body.String()
	}
	baseLine := func(script string) string {
		for _, line := range strings.Split(script, "\n") {
			if strings.HasPrefix(line, "BASE=") {
				return line
			}
		}
		return ""
	}

	for _, configured := range []string{"http://localhost:8080", ""} {
		h := New(t.TempDir(), configured)
		for _, tc := range []struct{ host, proto, want string }{
			{"kissops.internal:8080", "", "http://kissops.internal:8080"},
			{"10.0.0.5", "https", "https://10.0.0.5"},
			{"[fd00::5]:8080", "", "http://[fd00::5]:8080"},
		} {
			script := get(h, "/dl/install-cli.sh", tc.host, tc.proto)
			if got := baseLine(script); got != `BASE="`+tc.want+`"` {
				t.Errorf("BASE_URL %q, Host %q: %s, want BASE=%q", configured, tc.host, got, tc.want)
			}
			// The checksum is of the script this request is served.
			raw := sha256.Sum256([]byte(script))
			if sum := get(h, "/dl/install-cli.sh.sha256", tc.host, tc.proto); !strings.HasPrefix(sum, hex.EncodeToString(raw[:])) {
				t.Errorf("BASE_URL %q, Host %q: checksum %q does not match the served script", configured, tc.host, sum)
			}
		}
		for _, host := range []string{
			`evil".example.com`,
			"$(touch /tmp/pwned)",
			"`touch /tmp/pwned`",
			"evil example.com",
			"user@evil.example.com",
			"evil.example.com/path",
			"evil.example.com?x=1",
			"evil.example.com:80:80",
			"[fd00::5",
			"",
		} {
			script := get(h, "/dl/install-cli.sh", host, "")
			if got := baseLine(script); got != `BASE="`+configured+`"` {
				t.Errorf("BASE_URL %q, Host %q: %s, want the configured base", configured, host, got)
			}
			if host != "" && strings.Contains(script, host) {
				t.Errorf("BASE_URL %q: the script holds the Host %q", configured, host)
			}
		}
	}

	h := New(t.TempDir(), testBaseURL)
	if got := baseLine(get(h, "/dl/install-cli.sh", "other.example.com", "")); got != `BASE="`+testBaseURL+`"` {
		t.Errorf("configured BASE_URL: %s, want it over the request's host", got)
	}
}

// The script is piped straight into a shell on unknown machines: it must be
// syntactically valid POSIX sh, not just valid bash.
func TestCLIInstallScript_ShellSyntax(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found in PATH")
	}
	h := New(t.TempDir(), testBaseURL)
	rec := serve(t, h, http.MethodGet, "/dl/install-cli.sh")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	f := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(f, rec.Body.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shPath, "-n", f)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sh -n reported a syntax error: %v\n%s", err, out)
	}
}

// set -eu, no sudo invocation, checksum before install: the properties that
// make it defensible to pipe this into a shell without reading it first.
func TestCLIInstallScript_IsSafeToPipe(t *testing.T) {
	h := New(t.TempDir(), testBaseURL)
	rec := serve(t, h, http.MethodGet, "/dl/install-cli.sh")
	body := rec.Body.String()

	if !strings.Contains(body, "set -eu") {
		t.Errorf("script does not `set -eu`: %.200q", body)
	}
	// Comments are allowed to explain the no-sudo policy; only an actual
	// invocation (a non-comment line naming the command) is disqualifying.
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "sudo") {
			t.Errorf("CLI installer must never invoke sudo: %q", line)
		}
	}
}
