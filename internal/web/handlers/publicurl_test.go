// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every production deployment terminates TLS at a reverse proxy, so r.TLS is
// nil in the app and the old code emitted http:// URLs for an HTTPS instance.
// The worst of those was the agent installer: an ingest token and a root shell,
// over a first hop in cleartext.
func TestPublicBaseURL(t *testing.T) {
	cases := []struct {
		name    string
		fwd     string
		withTLS bool
		want    string
	}{
		{"behind a TLS-terminating proxy", "https", false, "https://kissops.example.com"},
		{"proxy chain keeps the client-most value", "https, http", false, "https://kissops.example.com"},
		{"proxy says plain http", "http", false, "http://kissops.example.com"},
		{"direct TLS, no proxy", "", true, "https://kissops.example.com"},
		{"direct plaintext, e.g. localhost", "", false, "http://kissops.example.com"},
		// A header we do not recognise must not end up in a URL we print.
		{"junk header falls back", "gopher", false, "http://kissops.example.com"},
		{"junk header falls back to real TLS", "javascript:", true, "https://kissops.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://kissops.example.com/hosts", nil)
			if tc.fwd != "" {
				r.Header.Set("X-Forwarded-Proto", tc.fwd)
			}
			if tc.withTLS {
				r.TLS = &tls.ConnectionState{}
			}
			if got := PublicBaseURL(r); got != tc.want {
				t.Errorf("PublicBaseURL = %q, want %q", got, tc.want)
			}
		})
	}
}
