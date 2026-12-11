// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"strings"
	"testing"
)

// TestValidateOrigins pins Important-5 of the final fix wave: an allowlist
// entry without a scheme used to be accepted by normalizeOrigins and then
// fail closed silently in ingest.OriginAllowed. validateOrigins must catch
// it at submit time instead.
func TestValidateOrigins(t *testing.T) {
	cases := []struct {
		name    string
		list    string
		wantErr bool
	}{
		{"empty allowlist means any origin", "", false},
		{"scheme and host", "https://a.example", false},
		{"wildcard host", "*.example.com", false},
		{"http on a local dev port", "http://localhost:5173", false},
		{"multiple valid entries", "https://a.example,*.example.com", false},
		{"missing scheme", "app.example.com", true},
		{"scheme with no host", "https://", true},
		{"bare wildcard dot", "*.", true},
		{"one bad entry among good ones", "https://a.example,app.example.com", true},
		{"too many entries", strings.TrimSuffix(strings.Repeat("https://a.example,", maxOriginEntries+1), ","), true},
		{"list too long", "https://" + strings.Repeat("a", maxOriginsListLen) + ".example", true},
		{"at the entry limit is fine", strings.TrimSuffix(strings.Repeat("*.example.com,", maxOriginEntries), ","), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOrigins(tc.list)
			if tc.wantErr && err == nil {
				t.Fatalf("validateOrigins(%q) = nil, want an error", tc.list)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validateOrigins(%q) = %v, want nil", tc.list, err)
			}
		})
	}
}

// TestValidatePublicKeyName bounds the display name so an unbounded value
// can't be stored and rendered back.
func TestValidatePublicKeyName(t *testing.T) {
	if err := validatePublicKeyName(""); err != nil {
		t.Fatalf("empty name (defaults to web later) must pass: %v", err)
	}
	if err := validatePublicKeyName("storefront"); err != nil {
		t.Fatalf("ordinary name must pass: %v", err)
	}
	if err := validatePublicKeyName(strings.Repeat("x", maxPublicKeyNameLen+1)); err == nil {
		t.Fatal("an over-long name must be rejected")
	}
}
