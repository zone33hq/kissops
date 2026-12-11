// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import "testing"

// Alert notifications must link to the public origin (BASE_URL), never to the
// listen address: "http://localhost:8080/alerts/…" is dead in an email.
func TestNotificationBaseURLIsThePublicOrigin(t *testing.T) {
	cases := map[string]string{
		"https://ops.example.com":  "https://ops.example.com",
		"https://ops.example.com/": "https://ops.example.com",
	}
	for in, want := range cases {
		got := notificationBaseURL(Config{BaseURL: in, HTTPAddr: ":8080"})
		if got != want {
			t.Errorf("notificationBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
}
