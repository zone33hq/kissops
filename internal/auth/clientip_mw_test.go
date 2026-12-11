// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestIP_UsesTrustedProxyForwardedFor(t *testing.T) {
	trusted, err := ParseCIDRs("172.16.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	var got string
	h := ClientIPMiddleware(trusted)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = RequestIP(r)
	}))

	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "172.18.0.5:41234"
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "203.0.113.9" {
		t.Fatalf("behind a trusted proxy: RequestIP = %q, want the hop it appended", got)
	}

	req = httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "198.51.100.7:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "198.51.100.7" {
		t.Fatalf("untrusted peer: RequestIP = %q, want RemoteAddr's host", got)
	}

	// No middleware: RemoteAddr's host, never the header.
	req = httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "198.51.100.7:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	if ip := RequestIP(req); ip != "198.51.100.7" {
		t.Fatalf("without middleware: RequestIP = %q", ip)
	}
}
