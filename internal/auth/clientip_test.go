// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	trusted, err := ParseCIDRs("172.16.0.0/12, 10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		remote, xff string
		trust       bool
		want        string
	}{
		{"203.0.113.9:4444", "198.51.100.1", true, "203.0.113.9"},          // untrusted peer: XFF ignored
		{"172.18.0.6:5555", "198.51.100.1", true, "198.51.100.1"},          // Caddy on the compose network
		{"172.18.0.6:5555", "1.2.3.4, 198.51.100.1", true, "198.51.100.1"}, // rightmost hop
		{"172.18.0.6:5555", "", true, "172.18.0.6"},                        // proxy sent nothing
		{"172.18.0.6:5555", "198.51.100.1", false, "172.18.0.6"},           // no trusted list
		{"[::1]:80", "", true, "::1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodPost, "/login", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		var tr = trusted
		if !c.trust {
			tr = nil
		}
		if got := ClientIP(r, tr); got != c.want {
			t.Errorf("remote=%s xff=%q trust=%v: got %q want %q", c.remote, c.xff, c.trust, got, c.want)
		}
	}
	if _, err := ParseCIDRs("not-a-cidr"); err == nil {
		t.Fatal("ParseCIDRs accepted garbage")
	}
}
