// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneyLoginThrottle pins hardening D4: the 11th password attempt for
// one address inside 15 minutes is refused with 429, on the form and the
// JSON login alike, and the generic message does not change.
func TestJourneyLoginThrottle(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		anon := a.Anon()
		form := url.Values{"email": {"throttle@example.com"}, "password": {"wrong"}}
		for i := 0; i < 10; i++ {
			anon.PostForm("/login", form).MustOK().Contains("Invalid email or password")
		}
		anon.PostForm("/login", form).MustStatus(http.StatusTooManyRequests).Contains("Invalid email or password")

		body := map[string]string{"email": "json@example.com", "password": "wrong"}
		for i := 0; i < 10; i++ {
			anon.PostJSON("/api/v1/auth/login", body).MustStatus(http.StatusUnauthorized).Contains("invalid email or password")
		}
		anon.PostJSON("/api/v1/auth/login", body).MustStatus(http.StatusTooManyRequests).Contains("invalid email or password")

		// The controller's fix for finding 3: a correct login is never
		// charged against the per-email budget, since Check only peeks and
		// nothing records on success. The public demo instance shares one
		// account, and teams script the JSON login — ten (then an eleventh)
		// correct attempts for the same address must all succeed.
		t.Run("correct_logins_are_never_throttled", func(t *testing.T) {
			anon := a.Anon()
			form := url.Values{"email": {"admin@example.com"}, "password": {"test-pass-12345"}}
			for i := 0; i < 11; i++ {
				anon.PostForm("/login", form).MustRedirect()
			}

			jsonBody := map[string]string{"email": "admin@example.com", "password": "test-pass-12345"}
			for i := 0; i < 11; i++ {
				anon.PostJSON("/api/v1/auth/login", jsonBody).MustOK()
			}
		})
	})
}
