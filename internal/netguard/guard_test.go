// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		wantBlocked  bool
	}{
		{"169.254.169.254", true, true}, // cloud metadata, always
		{"fe80::1", true, true},         // link-local v6, always
		{"224.0.0.1", true, true},       // multicast, always
		{"0.0.0.0", true, true},         // unspecified, always
		{"127.0.0.1", true, false},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"10.1.2.3", true, false},
		{"10.1.2.3", false, true},
		{"172.16.5.5", false, true},
		{"192.168.1.1", false, true},
		{"100.64.0.7", true, false}, // Tailscale CGNAT
		{"100.64.0.7", false, true},
		{"fd00::1", false, true},
		{"::ffff:10.0.0.1", false, true}, // IPv4-mapped private
		{"0.1.2.3", false, true},
		{"198.18.0.1", false, true}, // benchmarking
		{"198.19.255.1", true, false},
		{"240.0.0.1", false, true}, // reserved class E
		{"240.0.0.1", true, false},
		{"255.255.255.255", true, true},    // broadcast, always
		{"64:ff9b::a9fe:a9fe", true, true}, // NAT64 of 169.254.169.254, always
		{"64:ff9b::7f00:1", false, true},   // NAT64 of 127.0.0.1
		{"64:ff9b::7f00:1", true, false},   // ... allowed with AllowPrivate
		{"64:ff9b::101:101", false, false}, // NAT64 of 1.1.1.1
		{"64:ff9b:1::a00:1", false, true},  // local-use NAT64
		{"1.1.1.1", false, false},
		{"2606:4700:4700::1111", false, false},
	}
	for _, c := range cases {
		err := Policy{AllowPrivate: c.allowPrivate}.Check(net.ParseIP(c.ip))
		if (err != nil) != c.wantBlocked {
			t.Errorf("%s allowPrivate=%v: err=%v, wantBlocked=%v", c.ip, c.allowPrivate, err, c.wantBlocked)
		}
		if err != nil && !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: error is not ErrBlocked: %v", c.ip, err)
		}
	}
}

func fakeResolver(m map[string][]string) func(context.Context, string) ([]net.IP, error) {
	return func(_ context.Context, host string) ([]net.IP, error) {
		var out []net.IP
		for _, s := range m[host] {
			out = append(out, net.ParseIP(s))
		}
		if out == nil {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return out, nil
	}
}

func TestDialRefusesWhenAnyResolvedAddressIsBlocked(t *testing.T) {
	p := Policy{AllowPrivate: false, Resolve: fakeResolver(map[string][]string{
		"rebind.test": {"93.184.216.34", "127.0.0.1"},
	})}
	_, err := p.DialContext(context.Background(), "tcp", "rebind.test:80")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
}

func TestDialConnectsToCheckedAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	p := Policy{AllowPrivate: true, Resolve: fakeResolver(map[string][]string{"allowed.test": {"127.0.0.1"}})}
	client := &http.Client{Transport: p.Transport()}
	resp, err := client.Get("http://allowed.test:" + port + "/")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestRedirectHopIsChecked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	p := Policy{AllowPrivate: true, Resolve: fakeResolver(map[string][]string{"allowed.test": {"127.0.0.1"}})}
	client := &http.Client{Transport: p.Transport()}
	_, err := client.Get("http://allowed.test:" + port + "/")
	if err == nil || !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked on the redirect hop", err)
	}
}

func TestLiteralIPIsChecked(t *testing.T) {
	p := Policy{AllowPrivate: false}
	_, err := p.DialContext(context.Background(), "tcp", "10.0.0.1:443")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
}

func TestResolveAllowedRefusesLoopbackWithoutAllowPrivate(t *testing.T) {
	p := Policy{AllowPrivate: false}
	_, err := p.ResolveAllowed(context.Background(), "127.0.0.1")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
}

func TestResolveAllowedAllowsLoopbackWithAllowPrivate(t *testing.T) {
	p := Policy{AllowPrivate: true}
	ips, err := p.ResolveAllowed(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatalf("ResolveAllowed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "127.0.0.1" {
		t.Fatalf("ips = %v, want [127.0.0.1]", ips)
	}
}
