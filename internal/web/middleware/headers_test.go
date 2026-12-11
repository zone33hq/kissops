// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSecurityHeaders(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer") // a handler may tighten
		w.WriteHeader(200)
	})
	for _, hsts := range []bool{false, true} {
		rec := httptest.NewRecorder()
		SecurityHeaders(hsts)(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		h := rec.Header()
		want := map[string]string{
			"X-Content-Type-Options":     "nosniff",
			"X-Frame-Options":            "DENY",
			"Referrer-Policy":            "no-referrer",
			"Permissions-Policy":         "camera=(), microphone=(), geolocation=()",
			"Cross-Origin-Opener-Policy": "same-origin",
		}
		for k, v := range want {
			if h.Get(k) != v {
				t.Errorf("hsts=%v %s = %q, want %q", hsts, k, h.Get(k), v)
			}
		}
		if got := h.Get("Strict-Transport-Security"); (got != "") != hsts {
			t.Errorf("hsts=%v: HSTS header = %q", hsts, got)
		}
	}
}
