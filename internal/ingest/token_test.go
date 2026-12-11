// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestExtractToken_BasicAuthUsername covers what makes
// `curl "${KISSOPS_DSN%/*}/v1/ping/<name>"` work: curl turns the DSN's
// `token@host` userinfo into HTTP Basic auth, with the token as the
// username and no password. extractToken must fall through to it after the
// Bearer and X-Sentry-Auth checks find nothing.
func TestExtractToken_BasicAuthUsername(t *testing.T) {
	req := httptest.NewRequest("GET", "/v1/ping/nightly-backup", nil)
	req.SetBasicAuth("tok-abc123", "")
	if got := extractToken(req); got != "tok-abc123" {
		t.Fatalf("extractToken = %q, want %q", got, "tok-abc123")
	}
}

func TestExtractToken_BasicAuthEmptyUsernameIgnored(t *testing.T) {
	req := httptest.NewRequest("GET", "/v1/ping/nightly-backup", nil)
	req.SetBasicAuth("", "somepass")
	if got := extractToken(req); got != "" {
		t.Fatalf("extractToken = %q, want empty", got)
	}
}

func TestExtractToken_BearerTakesPrecedenceOverBasicAuth(t *testing.T) {
	req := httptest.NewRequest("GET", "/v1/ping/nightly-backup", nil)
	req.SetBasicAuth("basic-user", "")
	req.Header.Set("Authorization", "Bearer bearer-tok")
	if got := extractToken(req); got != "bearer-tok" {
		t.Fatalf("extractToken = %q, want bearer-tok", got)
	}
}

func TestRequireServerToken(t *testing.T) {
	rec := httptest.NewRecorder()
	if !requireServerToken(rec, &domain.IngestToken{Kind: domain.TokenKindServer}) {
		t.Fatal("server token refused")
	}
	rec = httptest.NewRecorder()
	if !requireServerToken(rec, &domain.IngestToken{}) {
		t.Fatal("legacy token with empty kind refused; it must read as server")
	}
	rec = httptest.NewRecorder()
	if requireServerToken(rec, &domain.IngestToken{Kind: domain.TokenKindPublic}) {
		t.Fatal("public token accepted")
	}
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"error":"public token"`) {
		t.Fatalf("public token: want 401 JSON, got %d %s", rec.Code, rec.Body.String())
	}
}
