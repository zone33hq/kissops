// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
)

// refusingProxy answers every request with status: a CONNECT allowlist that
// allows nothing (403), a proxy wanting credentials (407), and so on.
func refusingProxy(t *testing.T, status int) *url.URL {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status))
			}()
		}
	}()
	return &url.URL{Scheme: "http", Host: ln.Addr().String()}
}

func noLookups(t *testing.T) func(context.Context, string) ([]net.IP, error) {
	return func(_ context.Context, host string) ([]net.IP, error) {
		t.Errorf("unexpected DNS lookup of %q", host)
		return nil, fmt.Errorf("no DNS")
	}
}

func TestFailureStatusProxyErrors(t *testing.T) {
	for _, c := range []struct {
		kind netguard.ProxyErrorKind
		want string
	}{
		{netguard.ProxyUnreachable, StatusUnknown},
		{netguard.ProxyAuth, StatusUnknown},
		{netguard.ProxyRefused, StatusUnknown},
		{netguard.ProxyUpstream, StatusFail},
	} {
		err := fmt.Errorf("Get %q: %w", "https://x.test", &netguard.ProxyError{Kind: c.kind, Target: "x.test:443", Err: context.DeadlineExceeded})
		if got := FailureStatus(err); got != c.want {
			t.Errorf("kind %d: %q, want %q", c.kind, got, c.want)
		}
	}
	// Cancellation still wins over a proxy failure.
	err := &netguard.ProxyError{Kind: netguard.ProxyUpstream, Err: context.Canceled}
	if got := FailureStatus(err); got != StatusUnknown {
		t.Errorf("cancelled: %q", got)
	}
}

// Acceptance 3: a host the proxy refuses is "not measured" on every pass, so
// it can never reach UptimeDown's three consecutive failures; the heartbeat
// counts the refusals.
func TestRefusedByProxyIsNeverAFailure(t *testing.T) {
	p := netguard.Policy{Resolve: noLookups(t), Proxy: refusingProxy(t, http.StatusForbidden)}
	mons := []domain.PingMonitor{
		{ID: "https", OrgID: "o1", Kind: "uptime", URL: "https://zone33.fr/"},
		{ID: "tcp", OrgID: "o1", Kind: "tcp", Config: map[string]string{"host": "zone33.fr:22"}},
	}
	bus := &fakeBus{}
	now := time.Unix(1_800_000_000, 0)
	u := NewUptime(&fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": mons}}, bus, time.Minute, 2).
		WithPolicy(p).WithClock(func() time.Time { return now })
	for pass := 0; pass < 3; pass++ {
		u.Tick(context.Background())
		rec := findUptimeBeat(t)
		if rec.Fields["proxied"] != 2 || rec.Fields["proxy_refused"] != 2 || rec.Fields["proxy_unreachable"] != 0 {
			t.Fatalf("pass %d: beat fields %v", pass, rec.Fields)
		}
		now = now.Add(time.Minute)
	}
	evs := bus.seen()
	if len(evs) != 6 {
		t.Fatalf("%d pings, want 6", len(evs))
	}
	for _, e := range evs {
		if e.Status != StatusUnknown || !strings.Contains(e.Detail, "outbound proxy refused zone33.fr:") {
			t.Fatalf("monitor %s: %s %q", e.MonitorID, e.Status, e.Detail)
		}
	}
}

// Acceptance 4 (prober half): proxy down, unknown; no-proxy monitor measured.
func TestProxyDownIsNotMeasured(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	direct, _ := net.Listen("tcp", "127.0.0.1:0")
	defer direct.Close()
	go func() {
		for {
			c, err := direct.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	p := netguard.Policy{AllowPrivate: true, Proxy: &url.URL{Scheme: "http", Host: dead}}
	mons := []domain.PingMonitor{
		{ID: "out", OrgID: "o1", Kind: "uptime", URL: "https://zone33.fr/"},
		{ID: "lan", OrgID: "o1", Kind: "tcp", Config: map[string]string{"host": direct.Addr().String()}},
	}
	bus := &fakeBus{}
	NewUptime(&fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": mons}}, bus, time.Minute, 2).
		WithPolicy(p).Tick(context.Background())
	got := map[domain.PingMonitorID]*domain.PingEvent{}
	for _, e := range bus.seen() {
		got[e.MonitorID] = e
	}
	if e := got["out"]; e == nil || e.Status != StatusUnknown || !strings.Contains(e.Detail, "outbound proxy unreachable") {
		t.Fatalf("proxied monitor: %+v", e)
	}
	if e := got["lan"]; e == nil || e.Status != StatusOK {
		t.Fatalf("loopback monitor (direct): %+v", e)
	}
	if rec := findUptimeBeat(t); rec.Fields["proxy_unreachable"] != 1 || rec.Fields["proxied"] != 1 {
		t.Fatalf("beat fields %v", rec.Fields)
	}
}

func TestHTTP407ThroughProxyIsNotMeasured(t *testing.T) {
	p := netguard.Policy{Resolve: noLookups(t), Proxy: refusingProxy(t, http.StatusProxyAuthRequired)}
	env := Env{HTTP: &http.Client{Transport: p.Transport()}, Proxied: p.Proxied, Timeout: 3 * time.Second}
	res := httpKind{}.Probe(context.Background(), env, map[string]string{"url": "http://zone33.fr/"})
	if res.Status != StatusUnknown || res.Detail != "outbound proxy requires credentials" {
		t.Fatalf("plain http: %+v", res)
	}
	res = httpKind{}.Probe(context.Background(), env, map[string]string{"url": "https://zone33.fr/"})
	if res.Status != StatusUnknown || !strings.Contains(res.Detail, "outbound proxy requires credentials") {
		t.Fatalf("https: %+v", res)
	}
	// A 407 the monitor expects is the monitor's business.
	res = httpKind{}.Probe(context.Background(), env, map[string]string{"url": "http://zone33.fr/", "expected_status": "407"})
	if res.Status != StatusOK {
		t.Fatalf("expected 407: %+v", res)
	}
}

func TestProxy502IsAFailure(t *testing.T) {
	p := netguard.Policy{Resolve: noLookups(t), Proxy: refusingProxy(t, http.StatusBadGateway)}
	env := Env{HTTP: &http.Client{Transport: p.Transport()}, Proxied: p.Proxied, Timeout: 3 * time.Second}
	res := httpKind{}.Probe(context.Background(), env, map[string]string{"url": "https://zone33.fr/"})
	if res.Status != StatusFail || !strings.Contains(res.Detail, "outbound proxy could not reach zone33.fr:443") {
		t.Fatalf("%+v", res)
	}
}

// Acceptance 9: the DNS kind keys on the resolver (spec D9).
func TestDNSKindWithProxy(t *testing.T) {
	np, _ := netguard.ParseNoProxy("10.0.0.53")
	p := netguard.Policy{AllowPrivate: true, Proxy: &url.URL{Scheme: "http", Host: "10.0.0.1:3128"}, NoProxy: np}
	env := TestEnv()
	env.Proxied = p.Proxied
	env.LookupHost = func(context.Context, string) ([]string, error) { return []string{"203.0.113.7"}, nil }

	res := dnsKind{}.Probe(context.Background(), env, map[string]string{"record": "zone33.fr"})
	if res.Status != StatusOK {
		t.Fatalf("system resolver: %+v", res)
	}
	res = dnsKind{}.Probe(context.Background(), env, map[string]string{"record": "zone33.fr", "type": "TXT", "resolver": "1.1.1.1:53"})
	if res.Status != StatusUnknown || !strings.Contains(res.Detail, "cannot go through the outbound proxy") {
		t.Fatalf("resolver outside no-proxy: %+v", res)
	}
	// A resolver in the no-proxy list is asked directly (here it does not
	// exist, so the lookup fails as it would today, charged to the target).
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	env.Timeout = 200 * time.Millisecond
	res = dnsKind{}.Probe(ctx, env, map[string]string{"record": "zone33.fr", "type": "TXT", "resolver": "10.0.0.53:53"})
	if strings.Contains(res.Detail, "outbound proxy") {
		t.Fatalf("resolver in no-proxy: %+v", res)
	}
}
