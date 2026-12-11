// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/netguard"
)

func init() {
	Register(httpKind{})
}

// httpKind is the original uptime prober, now expressed through the Kind
// interface. It keeps the name "uptime" — that is the value already stored
// on every monitor row and the one existing tests, templates and the API
// validate against; the registry does not need it to match the Go type name.
type httpKind struct{}

func (httpKind) Name() string  { return "uptime" }
func (httpKind) Label() string { return "HTTP" }

func (httpKind) Fields() []Field {
	return []Field{
		{Key: "url", Label: "URL", Type: "text", Required: true},
		{Key: "method", Label: "Method", Type: "select", Options: []string{"GET", "HEAD", "POST"}, Default: "GET"},
		{Key: "expected_status", Label: "Expected status", Type: "number", Default: "200"},
		{Key: "timeout_seconds", Label: "Timeout (seconds)", Type: "number", Default: "10"},
		{Key: "body_contains", Label: "Body contains", Type: "text"},
	}
}

func (h httpKind) Validate(cfg map[string]string) error { return ValidateFields(h.Fields(), cfg) }

func (httpKind) Target(cfg map[string]string) string { return cfg["url"] }

// Probe is today's Uptime.probe body, unchanged in behavior: same timeout
// default and cap, same status/method defaults, same bounded content
// assertion, same leaf-certificate capture for HTTPS targets. cfg carries
// what used to be typed PingMonitor columns as strings; the runner builds
// that map (see ConfigFor in uptime.go).
func (httpKind) Probe(ctx context.Context, env Env, cfg map[string]string) Result {
	timeout := env.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if v := cfg["timeout_seconds"]; v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			timeout = time.Duration(secs) * time.Second
		}
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}

	method := cfg["method"]
	if method == "" {
		method = http.MethodGet
	}

	want := http.StatusOK
	if v := cfg["expected_status"]; v != "" {
		if code, err := strconv.Atoi(v); err == nil && code != 0 {
			want = code
		}
	}

	url := cfg["url"]
	assertion := cfg["body_contains"]

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, method, url, nil)
	if err != nil {
		// The request never left this host, so nothing was measured.
		return Result{Status: StatusUnknown, Detail: err.Error()}
	}
	req.Header.Set("User-Agent", "KissOPS-Uptime/1.0")

	client := env.HTTP
	if client == nil {
		client = http.DefaultClient
	}

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		// Network failure / TLS / timeout / netguard refusal / our own
		// shutdown. FailureStatus decides which of those the target is
		// accountable for; the error text (including a blocked-destination
		// reason) becomes the ping's Detail either way. A blocked destination
		// also gets a server log line: an operator watching the log, not just
		// the monitor's own history, needs to see egress being refused.
		if errors.Is(err, netguard.ErrBlocked) {
			slog.Warn("probes: monitor blocked by egress policy", "url", url, "err", err)
		}
		return Result{Status: FailureStatus(err), DurationMS: elapsed.Milliseconds(), Detail: err.Error()}
	}
	// Read a bounded prefix before closing: it doubles as the drain that lets
	// the connection be reused, and it is what the content assertion needs.
	// Capped because a probe must not pull a large page into memory every
	// minute — an assertion string is expected near the top of a document.
	var body []byte
	if assertion != "" {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, maxAssertBytes))
	}
	resp.Body.Close()

	var tlsExpiresAt *time.Time
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		exp := resp.TLS.PeerCertificates[0].NotAfter
		tlsExpiresAt = &exp
	}

	// A 407 to a plain http:// request sent through the outbound proxy is the
	// proxy asking for credentials, not the target answering (spec D10).
	// Over https:// the proxy's 407 arrives as a ProxyError instead.
	if resp.StatusCode == http.StatusProxyAuthRequired && want != http.StatusProxyAuthRequired &&
		resp.Request != nil && resp.Request.URL.Scheme == "http" && env.proxied(resp.Request.URL.Hostname()) {
		return Result{Status: StatusUnknown, DurationMS: elapsed.Milliseconds(), Detail: "outbound proxy requires credentials"}
	}

	status := StatusOK
	var detail string
	if resp.StatusCode != want {
		status = StatusFail
		detail = fmt.Sprintf("unexpected status %d, want %d", resp.StatusCode, want)
	}
	// A status code proves the server answered, not that the page works: a
	// broken theme, a failed deploy and a database error page all return 200.
	// When an assertion is configured, the body has to carry it too.
	if status == StatusOK && assertion != "" && !bytes.Contains(body, []byte(assertion)) {
		status = StatusFail
		detail = fmt.Sprintf("body does not contain %q", assertion)
	}

	return Result{Status: status, DurationMS: elapsed.Milliseconds(), Detail: detail, TLSExpiresAt: tlsExpiresAt}
}
