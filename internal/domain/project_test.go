// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"regexp"
	"testing"
	"time"
)

// TestActiveServerToken pins the Critical-1 fix: ListIngestTokens orders
// unrevoked-first then newest-first, so a public key created after the
// server token would sort ahead of it. Callers building install snippets
// must never receive a public token back from this helper.
func TestActiveServerToken(t *testing.T) {
	revokedAt := time.Now().UTC()

	t.Run("public-first ordering returns the server token", func(t *testing.T) {
		tokens := []IngestToken{
			{ID: "tok_pub", Kind: TokenKindPublic, Token: "pub_newer"},
			{ID: "tok_srv", Kind: TokenKindServer, Token: "srv_older"},
		}
		got := ActiveServerToken(tokens)
		if got == nil || got.Token != "srv_older" {
			t.Fatalf("ActiveServerToken() = %+v, want the server token", got)
		}
	})

	t.Run("only-public returns nil", func(t *testing.T) {
		tokens := []IngestToken{
			{ID: "tok_pub", Kind: TokenKindPublic, Token: "pub_only"},
		}
		if got := ActiveServerToken(tokens); got != nil {
			t.Fatalf("ActiveServerToken() = %+v, want nil", got)
		}
	})

	t.Run("revoked server + active server returns the active one", func(t *testing.T) {
		tokens := []IngestToken{
			{ID: "tok_srv_old", Kind: TokenKindServer, Token: "srv_old", RevokedAt: &revokedAt},
			{ID: "tok_srv_new", Kind: TokenKindServer, Token: "srv_new"},
		}
		got := ActiveServerToken(tokens)
		if got == nil || got.Token != "srv_new" {
			t.Fatalf("ActiveServerToken() = %+v, want srv_new", got)
		}
	})
}

// TestNewTokenValueIsDSNSafe pins L1: the JavaScript SDKs parse the DSN with
// a regex whose key part is \w+, so the token alphabet must never contain
// "-" or "_" (base64url's extra characters). Hex is the alphabet Sentry's
// own keys use.
func TestNewTokenValueIsDSNSafe(t *testing.T) {
	hexRe := regexp.MustCompile(`^[0-9a-f]{48}$`)
	seen := make(map[string]bool, 100)
	for i := 0; i < 100; i++ {
		v := NewTokenValue(24)
		if !hexRe.MatchString(v) {
			t.Fatalf("NewTokenValue(24) = %q, want 48 lowercase hex chars", v)
		}
		if seen[v] {
			t.Fatalf("NewTokenValue(24) produced a duplicate: %q", v)
		}
		seen[v] = true
	}
}
