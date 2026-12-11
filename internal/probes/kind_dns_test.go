// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

// Every test in this file is hermetic except TestDNS_TXTAgainstRealNetwork,
// which is gated on KISSOPS_TEST_NETWORK=1 and skipped otherwise — see that
// test below. A/AAAA tests inject LookupHost; they never touch the network.

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeLookupHost stands in for Env.LookupHost so A/AAAA tests never touch
// the real network: err, when set, is returned for every host; otherwise
// the map supplies the answers (or none, for the NXDOMAIN-style case).
func fakeLookupHost(answers map[string][]string, err error) func(context.Context, string) ([]string, error) {
	return func(_ context.Context, host string) ([]string, error) {
		if err != nil {
			return nil, err
		}
		return answers[host], nil
	}
}

func TestDNS_A_OK(t *testing.T) {
	k, ok := Lookup("dns")
	if !ok {
		t.Fatal("dns kind not registered")
	}
	env := Env{LookupHost: fakeLookupHost(map[string][]string{"example.com": {"93.184.216.34"}}, nil), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "A"})
	if res.Status != "ok" || res.Detail != "93.184.216.34" {
		t.Fatalf("res = %+v", res)
	}
}

func TestDNS_AAAA_FiltersToIPv6(t *testing.T) {
	k, _ := Lookup("dns")
	env := Env{LookupHost: fakeLookupHost(map[string][]string{
		"example.com": {"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"},
	}, nil), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "AAAA"})
	if res.Status != "ok" || res.Detail != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("res = %+v", res)
	}
}

// TestDNS_ZeroTimeoutUsesDefault is dnsKind's half of the tcp kind's
// zero-Timeout test: an Env built without setting Timeout must not expire
// its context before the injected LookupHost even runs.
func TestDNS_ZeroTimeoutUsesDefault(t *testing.T) {
	k, _ := Lookup("dns")
	env := Env{LookupHost: fakeLookupHost(map[string][]string{"example.com": {"93.184.216.34"}}, nil), Timeout: 0}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "A"})
	if res.Status != "ok" || res.Detail != "93.184.216.34" {
		t.Fatalf("zero Timeout: %+v, want ok", res)
	}
}

func TestDNS_LookupErrorFails(t *testing.T) {
	k, _ := Lookup("dns")
	lookupErr := &net.DNSError{Err: "no such host", Name: "nope.invalid", IsNotFound: true}
	env := Env{LookupHost: fakeLookupHost(nil, lookupErr), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "nope.invalid", "type": "A"})
	if res.Status != "fail" || res.Detail != shortErr(lookupErr) {
		t.Fatalf("res = %+v, want Detail %q", res, shortErr(lookupErr))
	}
}

func TestDNS_NoAnswersFails(t *testing.T) {
	k, _ := Lookup("dns")
	env := Env{LookupHost: fakeLookupHost(map[string][]string{}, nil), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "A"})
	if res.Status != "fail" || res.Detail != "no answers" {
		t.Fatalf("res = %+v", res)
	}
}

// TestDNS_A_AAAAOnlyHostFailsNoAnswers is the mirror of the AAAA filter
// test: an A query against a host that only has an IPv6 answer must find
// nothing to report, not silently pass the IPv6 address through.
func TestDNS_A_AAAAOnlyHostFailsNoAnswers(t *testing.T) {
	k, _ := Lookup("dns")
	env := Env{LookupHost: fakeLookupHost(map[string][]string{
		"example.com": {"2606:2800:220:1:248:1893:25c8:1946"},
	}, nil), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "A"})
	if res.Status != "fail" || res.Detail != "no answers" {
		t.Fatalf("res = %+v", res)
	}
}

// withLookupCNAME swaps the lookupCNAME seam for the duration of a test, so
// the CNAME branch of the dns kind can be tested without a real resolver.
func withLookupCNAME(t *testing.T, fn func(ctx context.Context, r *net.Resolver, host string) (string, error)) {
	t.Helper()
	orig := lookupCNAME
	lookupCNAME = fn
	t.Cleanup(func() { lookupCNAME = orig })
}

// TestDNS_CNAME_NoAliasFailsNoAnswers covers the bug this kind used to have:
// net.Resolver.LookupCNAME does not error for a host with no CNAME record,
// it returns that host's own canonical name instead. Reporting that as "ok"
// would be a false positive — the monitor answers, but there is no alias.
func TestDNS_CNAME_NoAliasFailsNoAnswers(t *testing.T) {
	withLookupCNAME(t, func(_ context.Context, _ *net.Resolver, host string) (string, error) {
		return host + ".", nil // canonical form of the queried name: no real alias
	})
	k, _ := Lookup("dns")
	res := k.Probe(context.Background(), TestEnv(), map[string]string{"record": "example.com", "type": "CNAME"})
	if res.Status != "fail" || res.Detail != "no answers" {
		t.Fatalf("res = %+v", res)
	}
}

func TestDNS_CNAME_RealAliasOK(t *testing.T) {
	withLookupCNAME(t, func(_ context.Context, _ *net.Resolver, _ string) (string, error) {
		return "target.example.net.", nil
	})
	k, _ := Lookup("dns")
	res := k.Probe(context.Background(), TestEnv(), map[string]string{"record": "www.example.com", "type": "CNAME"})
	if res.Status != "ok" || res.Detail != "target.example.net." {
		t.Fatalf("res = %+v", res)
	}
}

func TestDNS_ExpectMismatchFails(t *testing.T) {
	k, _ := Lookup("dns")
	env := Env{LookupHost: fakeLookupHost(map[string][]string{"example.com": {"93.184.216.34"}}, nil), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "A", "expect": "10.0.0.1"})
	if res.Status != "fail" || !strings.Contains(res.Detail, "expected 10.0.0.1") || !strings.Contains(res.Detail, "93.184.216.34") {
		t.Fatalf("res = %+v", res)
	}
}

func TestDNS_ExpectMatchOK(t *testing.T) {
	k, _ := Lookup("dns")
	env := Env{LookupHost: fakeLookupHost(map[string][]string{"example.com": {"93.184.216.34"}}, nil), Timeout: time.Second}
	res := k.Probe(context.Background(), env, map[string]string{"record": "example.com", "type": "A", "expect": "93.184"})
	if res.Status != "ok" {
		t.Fatalf("res = %+v", res)
	}
}

func TestDNS_Validate(t *testing.T) {
	k, _ := Lookup("dns")
	if err := k.Validate(map[string]string{"record": "example.com", "type": "BOGUS"}); err == nil {
		t.Fatal("bogus record type must not validate")
	}
	if err := k.Validate(map[string]string{"record": "example.com", "resolver": "not-a-hostport"}); err == nil {
		t.Fatal("resolver without a port must not validate")
	}
	if err := k.Validate(map[string]string{"record": "example.com", "type": "A", "resolver": "1.1.1.1:53"}); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if err := k.Validate(map[string]string{}); err == nil {
		t.Fatal("missing record must not validate")
	}
}

// TestDNS_TXTAgainstRealNetwork is the one test in this file that leaves the
// machine: gated so the default `go test` run stays hermetic. Run with
// KISSOPS_TEST_NETWORK=1 to exercise the net.Resolver-backed TXT path for
// real, against example.org.
func TestDNS_TXTAgainstRealNetwork(t *testing.T) {
	if os.Getenv("KISSOPS_TEST_NETWORK") != "1" {
		t.Skip("set KISSOPS_TEST_NETWORK=1 to run DNS kind tests against the real network")
	}
	k, _ := Lookup("dns")
	res := k.Probe(context.Background(), TestEnv(), map[string]string{"record": "example.org", "type": "TXT"})
	if res.Status != "ok" || res.Detail == "" {
		t.Fatalf("res = %+v", res)
	}
}
