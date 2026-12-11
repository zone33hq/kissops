// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
)

func TestJourneyHeadersAndSecureCookie(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		h := a.Anon().Get("/login").MustOK().Header
		if h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("security headers missing: %v", h)
		}
		if h.Get("Strict-Transport-Security") != "" {
			t.Fatal("HSTS set although BASE_URL is not https")
		}
		r := a.Anon().PostForm("/login", url.Values{"email": {"admin@example.com"}, "password": {"test-pass-12345"}}).MustRedirect()
		if strings.Contains(strings.Join(r.Header["Set-Cookie"], ";"), "Secure") {
			t.Fatal("cookie marked Secure although BASE_URL is not https")
		}
	})

	a := apptest.New(t, apptest.WithConfig(func(c *app.Config) { c.BaseURL = "https://ops.example.com" }))
	r := a.Anon().PostForm("/login", url.Values{"email": {"admin@example.com"}, "password": {"test-pass-12345"}}).MustRedirect()
	sc := strings.Join(r.Header["Set-Cookie"], ";")
	if !strings.Contains(sc, "Secure") || !strings.Contains(sc, "HttpOnly") {
		t.Fatalf("https BASE_URL: Set-Cookie = %q, want Secure and HttpOnly", sc)
	}
	if a.Anon().Get("/login").Header.Get("Strict-Transport-Security") == "" {
		t.Fatal("https BASE_URL: HSTS missing")
	}
}
