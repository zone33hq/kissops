// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package installer serves the agent installer, the CLI installer, and their
// binaries from the running KissOPS instance.
//
// Why the instance and not a CDN: the install command the Hosts page prints
// carries a per-instance ingest token, and the binary it fetches has to match
// the server that will receive its metrics. More importantly, a KissOPS running
// on a private network — which is the deployment this product is sold on — has
// no route to a CDN. An agent installer that needs the public internet
// contradicts the pitch.
//
// The script is embedded, because it is small and must never be missing. The
// binaries are read from disk, because embedding 12 MB of cross-compiled
// binaries would make `go build ./...` depend on having run `make agent-cross`
// first, and a fresh clone would not compile.
package installer

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/zone33hq/kissops/internal/publicurl"
)

//go:embed install.sh
var installScript []byte

//go:embed cli-install.sh
var cliInstallScriptTemplate []byte

// cliBaseURLPlaceholder is substituted with the instance's own public base
// URL when the CLI installer is served. A `curl | sh` one-liner has no other
// way to learn the host it was fetched from — unlike the agent installer,
// which takes KISSOPS_INGEST_URL from the caller (it's on the Hosts page
// alongside the token the agent needs anyway).
const cliBaseURLPlaceholder = "__KISSOPS_BASE_URL__"

// AgentDir is where the cross-compiled agent and CLI binaries live. The
// Docker image builds them to /app/agent; a from-source run finds them in
// ./bin after `make agent-cross cli-cross`.
const defaultAgentDir = "./bin"

// Handler serves:
//
//	GET /dl/install-agent.sh               the agent installer
//	GET /dl/install-agent.sh.sha256        its checksum
//	GET /dl/install-cli.sh                 the CLI installer
//	GET /dl/install-cli.sh.sha256          its checksum
//	GET /dl/kissops-agent-linux-amd64      the agent binary
//	GET /dl/kissops-agent-linux-arm64
//	GET /dl/kissops-cli-linux-amd64        the CLI binary
//	GET /dl/kissops-cli-linux-arm64
//	GET /dl/kissops-cli-darwin-amd64
//	GET /dl/kissops-cli-darwin-arm64
//	GET /dl/<name>.sha256                  computed, never stored
type Handler struct {
	dir     string
	baseURL string

	sums   map[string]string
	sumsMu sync.RWMutex
}

func New(dir, baseURL string) *Handler {
	if dir == "" {
		dir = os.Getenv("KISSOPS_AGENT_DIR")
	}
	if dir == "" {
		dir = defaultAgentDir
	}
	return &Handler{dir: dir, baseURL: baseURL, sums: map[string]string{}}
}

// ServeScript handles GET /dl/install-agent.sh and its .sha256.
func (h *Handler) ServeScript(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, ".sha256") {
		sum := sha256.Sum256(installScript)
		writeSum(w, hex.EncodeToString(sum[:]), "install-agent.sh")
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	// The installer is meant to be read before it is run. Never cached, so a
	// fixed script reaches the next person immediately.
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(installScript)
}

// ServeCLIInstallScript handles GET /dl/install-cli.sh and its .sha256. It
// substitutes this instance's own base URL (scriptBaseURL) into the embedded
// template before serving, so a bare `curl -fsSL <base>/dl/install-cli.sh | sh`
// needs no env vars from the caller.
func (h *Handler) ServeCLIInstallScript(w http.ResponseWriter, r *http.Request) {
	script := bytes.ReplaceAll(cliInstallScriptTemplate, []byte(cliBaseURLPlaceholder), []byte(h.scriptBaseURL(r)))

	if strings.HasSuffix(r.URL.Path, ".sha256") {
		sum := sha256.Sum256(script)
		writeSum(w, hex.EncodeToString(sum[:]), "install-cli.sh")
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	// Same reasoning as ServeScript: read before run, so never cached.
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(script)
}

// scriptBaseURL is the base URL a served script downloads from: the
// configured one, unless it is empty or BASE_URL's default, which is right
// only on the server's own machine (a SQLite instance nobody gave a BASE_URL).
// Then it is the base URL the request came in on, provided it passes
// safeBaseURL — it lands in a script piped to sh, and the Host header is the
// client's — else the configured one again.
func (h *Handler) scriptBaseURL(r *http.Request) string {
	if h.baseURL != "" && h.baseURL != publicurl.DefaultBaseURL {
		return h.baseURL
	}
	if derived := publicurl.FromRequest(r); safeBaseURL.MatchString(derived) {
		return derived
	}
	return h.baseURL
}

// safeBaseURL matches a base URL made only of an http or https scheme, a host
// (letters, digits, dots and hyphens, or a bracketed IPv6 literal) and an
// optional port: no path, query, user info, whitespace, quote, $ or backtick.
var safeBaseURL = regexp.MustCompile(`^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)

// ServeBinary handles GET /dl/{name} and GET /dl/{name}.sha256, for the agent
// and the CLI binaries alike: their names cannot collide (kissops-agent-* and
// kissops-cli-*).
func (h *Handler) ServeBinary(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	wantSum := strings.HasSuffix(name, ".sha256")
	name = strings.TrimSuffix(name, ".sha256")

	// The only path traversal defence that is worth trusting: an allow-list.
	if !allowedBinary(name) {
		http.NotFound(w, r)
		return
	}
	h.serveBinaryFile(w, r, name, wantSum)
}

// serveBinaryFile is the tail of ServeBinary once the name has cleared the
// allow-list: hash-on-demand for the .sha256 sibling, or stream the file
// itself.
func (h *Handler) serveBinaryFile(w http.ResponseWriter, r *http.Request, name string, wantSum bool) {
	path := filepath.Join(h.dir, name)

	if wantSum {
		sum, err := h.sumFor(path)
		if err != nil {
			h.explainMissing(w, name, err)
			return
		}
		writeSum(w, sum, name)
		return
	}

	f, err := os.Open(path)
	if err != nil {
		h.explainMissing(w, name, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		h.explainMissing(w, name, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// explainMissing says how to fix a missing binary rather than returning a bare
// 404: this endpoint is reached by an installer script on someone else's
// machine, and "not found" tells them nothing actionable. The message is
// generic across agent and CLI binaries — both live in the same directory and
// are built by the same two make targets.
func (h *Handler) explainMissing(w http.ResponseWriter, name string, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	fmt.Fprintf(w, "%s is not available on this instance.\n\n", name)
	fmt.Fprintf(w, "The server looks for agent and CLI binaries in %s.\n", h.dir)
	fmt.Fprint(w, "Build them with `make agent-cross cli-cross`, or set\n")
	fmt.Fprint(w, "KISSOPS_AGENT_DIR to wherever they live. The official image ships\n")
	fmt.Fprint(w, "them already.\n")
}

// sumFor hashes a binary once and caches it: the file does not change while the
// process runs, and hashing 6 MB on every installer run is waste.
func (h *Handler) sumFor(path string) (string, error) {
	h.sumsMu.RLock()
	sum, ok := h.sums[path]
	h.sumsMu.RUnlock()
	if ok {
		return sum, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	raw := sha256.Sum256(b)
	sum = hex.EncodeToString(raw[:])
	h.sumsMu.Lock()
	h.sums[path] = sum
	h.sumsMu.Unlock()
	return sum, nil
}

func allowedBinary(name string) bool {
	switch name {
	case "kissops-agent-linux-amd64", "kissops-agent-linux-arm64",
		"kissops-cli-linux-amd64", "kissops-cli-linux-arm64",
		"kissops-cli-darwin-amd64", "kissops-cli-darwin-arm64":
		return true
	}
	return false
}

// writeSum emits the two-field format sha256sum -c expects.
func writeSum(w http.ResponseWriter, sum, name string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, "%s  %s\n", sum, name)
}
