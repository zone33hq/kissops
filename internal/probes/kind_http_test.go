// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/netguard"
)

// TestHTTPKindProbe_LogsBlockedDestination proves the parity fix: a probe
// refused by the outbound policy still writes a server log line, the way
// the pre-registry Uptime.probe did (`probes: monitor %s: %v`), in addition
// to carrying the reason in Result.Detail for the monitor's own history.
// An operator watching the server log, not just one monitor's page, needs
// to see egress being blocked.
func TestHTTPKindProbe_LogsBlockedDestination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()

	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })

	client := &http.Client{Transport: netguard.Policy{AllowPrivate: false}.Transport()}
	env := Env{HTTP: client, Timeout: time.Second}
	res := httpKind{}.Probe(context.Background(), env, map[string]string{"url": srv.URL})

	// Blocked by our own egress policy is a configuration fault on our side,
	// not the target failing: the request never reached it, so the probe
	// records "we did not measure" and the SLA ignores the sample.
	if res.Status != StatusUnknown {
		t.Fatalf("status = %q, want %q (our egress policy refused; the target was never asked)", res.Status, StatusUnknown)
	}
	if !strings.Contains(res.Detail, "blocked") {
		t.Fatalf("Detail = %q, want it to mention the blocked destination", res.Detail)
	}
	if !strings.Contains(buf.String(), "blocked") {
		t.Fatalf("log output = %q, want a server log line mentioning the blocked destination", buf.String())
	}
}
