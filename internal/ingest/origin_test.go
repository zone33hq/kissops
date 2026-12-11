// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import "testing"

func TestOriginAllowed(t *testing.T) {
	cases := []struct {
		list, origin string
		want         bool
	}{
		{"", "https://anything.example", true},
		{"", "", true},
		{"https://app.example.com", "https://app.example.com", true},
		{"https://app.example.com", "https://APP.example.com", true},
		{"https://app.example.com", "http://app.example.com", false},
		{"https://app.example.com", "https://app.example.com:8443", false},
		{"https://app.example.com:8443", "https://app.example.com:8443", true},
		{"https://a.example, https://b.example", "https://b.example", true},
		{"*.example.com", "https://x.example.com", true},
		{"*.example.com", "http://a.b.example.com", true},
		{"*.example.com", "https://example.com", false},
		{"*.example.com", "https://notexample.com", false},
		{"https://app.example.com", "", false},
		{"https://app.example.com", "null", false},
	}
	for _, c := range cases {
		if got := OriginAllowed(c.list, c.origin); got != c.want {
			t.Errorf("OriginAllowed(%q, %q) = %v, want %v", c.list, c.origin, got, c.want)
		}
	}
}
