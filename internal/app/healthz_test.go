// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthzIsPublicAndSaysNothing(t *testing.T) {
	rec := httptest.NewRecorder()
	healthz(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.TrimSpace(body) != "ok" {
		t.Fatalf("body = %q, want \"ok\"", body)
	}
	// The whole point of the endpoint: it must not name the build.
	for _, leak := range []string{Version, Commit, BuildTime, "version", "commit", "build"} {
		if leak != "dev" && strings.Contains(strings.ToLower(body), strings.ToLower(leak)) {
			t.Fatalf("healthz body leaks build information: %q", body)
		}
	}
}
