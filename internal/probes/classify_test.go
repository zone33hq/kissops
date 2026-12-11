// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/netguard"
)

// The whole taxonomy in one table. The question is always the same: did the
// request leave our host and get an answer from the target? No means we did not
// measure (StatusUnknown, excluded from the SLA); yes means the target is
// accountable (StatusFail).
func TestFailureStatusClassifiesByWhoseFaultItIs(t *testing.T) {
	blocked := &netguard.BlockedError{Host: "metadata.internal", IP: net.ParseIP("169.254.169.254"), Reason: "link-local"}

	cases := []struct {
		name string
		err  error
		want string
	}{
		// Ours: the probe never got an answer from anything.
		{"shutdown cancels the probe", context.Canceled, StatusUnknown},
		{"cancellation wrapped by the http client", fmt.Errorf("Get %q: %w", "https://x.test", context.Canceled), StatusUnknown},
		{"our egress policy refused", blocked, StatusUnknown},
		{"egress refusal wrapped", fmt.Errorf("dial: %w", blocked), StatusUnknown},

		// Theirs: the target was asked and did not answer acceptably.
		{"probe timeout means the target was too slow", context.DeadlineExceeded, StatusFail},
		{"timeout wrapped by the http client", fmt.Errorf("Get %q: %w", "https://x.test", context.DeadlineExceeded), StatusFail},
		{"connection refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, StatusFail},
		{"connection reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, StatusFail},
		{"DNS failure of the target's own name", &net.DNSError{Err: "no such host", Name: "x.test", IsNotFound: true}, StatusFail},
		{"TLS rejected", errors.New("tls: failed to verify certificate"), StatusFail},
		{"anything unrecognised is the target's", errors.New("something else entirely"), StatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FailureStatus(tc.err); got != tc.want {
				t.Errorf("FailureStatus(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// A deadline that fired because the parent context was cancelled is still a
// cancellation: errors.Is reports both on a wrapped chain, and "ours" has to
// win, or a deploy during a slow probe would be charged to the service.
func TestFailureStatusPrefersCancellationOverDeadline(t *testing.T) {
	err := fmt.Errorf("%w (and %w)", context.Canceled, context.DeadlineExceeded)
	if got := FailureStatus(err); got != StatusUnknown {
		t.Errorf("FailureStatus(cancelled+deadline) = %q, want %q", got, StatusUnknown)
	}
}

// The regression that started this: a probe interrupted by a deploy used to be
// recorded as the target failing, so every `make ship` charged every monitor's
// availability for our own restart.
func TestHTTPProbeCancelledByShutdownIsNotTheTargetsFault(t *testing.T) {
	// A server that never answers, so the probe is still in flight when the
	// context is cancelled — exactly the shutdown case.
	hang := make(chan struct{})
	defer close(hang)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	k, ok := Lookup("uptime")
	if !ok {
		t.Fatal("uptime kind not registered")
	}
	res := k.Probe(ctx, Env{HTTP: srv.Client(), Timeout: 10 * time.Second}, map[string]string{
		"url": srv.URL, "method": "GET", "expected_status": "200", "timeout_seconds": "10",
	})
	if res.Status != StatusUnknown {
		t.Fatalf("probe cancelled mid-flight recorded %q, want %q — a deploy must not count as downtime", res.Status, StatusUnknown)
	}
}

// An egress refusal is a configuration fault on our side; the target was never
// asked anything.
func TestHTTPProbeBlockedByEgressPolicyIsNotTheTargetsFault(t *testing.T) {
	blocked := &netguard.BlockedError{Host: "metadata.internal", IP: net.ParseIP("169.254.169.254"), Reason: "link-local"}
	k, _ := Lookup("uptime")
	res := k.Probe(context.Background(), Env{
		HTTP:    &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, blocked })},
		Timeout: time.Second,
	}, map[string]string{"url": "https://metadata.internal/", "method": "GET", "expected_status": "200"})
	if res.Status != StatusUnknown {
		t.Fatalf("blocked destination recorded %q, want %q", res.Status, StatusUnknown)
	}
}

// A target that is genuinely slow still counts against it: the per-probe
// timeout firing is the oldest definition of down there is.
func TestHTTPProbeTimeoutIsStillTheTargetsFault(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	k, _ := Lookup("uptime")
	res := k.Probe(context.Background(), Env{HTTP: srv.Client(), Timeout: 50 * time.Millisecond}, map[string]string{
		"url": srv.URL, "method": "GET", "expected_status": "200", "timeout_seconds": "0",
	})
	if res.Status != StatusFail {
		t.Fatalf("probe timeout recorded %q, want %q", res.Status, StatusFail)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
