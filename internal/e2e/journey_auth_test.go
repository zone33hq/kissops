// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// setCookieValue extracts the value of the named cookie from r's Set-Cookie
// header(s). http.Response.Cookies() only reads r.Header, so a bare struct
// literal carrying just that field is enough — no other Response field is
// touched by Cookies().
func setCookieValue(t *testing.T, r *apptest.Resp, name string) string {
	t.Helper()
	for _, c := range (&http.Response{Header: r.Header}).Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	t.Fatalf("setCookieValue: no %q cookie in response (Set-Cookie: %v)", name, r.Header["Set-Cookie"])
	return ""
}

// TestJourneyAuth covers the four ways into and out of a session: password
// login (good and bad), logout, and the magic-link one-time-consume.
func TestJourneyAuth(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		anon := a.Anon()
		anon.Get("/login").MustOK().Contains("KissOPS")

		// Bad password: internal/web/handlers/auth.go's HandleLogin re-renders
		// the login page (200) with the generic error and the submitted email
		// preserved — it never redirects, so this pins the real status/body
		// rather than the brief's defensive "if it happened to redirect"
		// guess.
		bad := anon.PostForm("/login", url.Values{"email": {"admin@example.com"}, "password": {"wrong"}})
		bad.MustOK().Contains("Invalid email or password")
		if bad.Header.Get("Location") != "" {
			t.Fatalf("bad password: unexpected Location header %q", bad.Header.Get("Location"))
		}

		good := anon.PostForm("/login", url.Values{"email": {"admin@example.com"}, "password": {"test-pass-12345"}}).MustRedirect()
		cookie := setCookieValue(t, good, "sess")
		sess := a.SessionFromCookie(cookie)
		sess.Get("/projects").MustOK()

		sess.PostForm("/logout", nil).MustRedirect()
		loggedOut := sess.Get("/projects").MustRedirect()
		if loc := loggedOut.Header.Get("Location"); loc != "/login" {
			t.Fatalf("after logout, GET /projects redirected to %q, want /login", loc)
		}

		// Magic link: created directly through the store (the email delivery
		// path is not under test here), then consumed once.
		ml := a.CreateMagicLink("admin@example.com")
		a.Anon().Get("/login/magic/" + ml).MustRedirect()

		// Second consume of the same token: ConsumeMagicLink
		// (internal/storage/sqlstore/meta_invitations.go) requires
		// consumed_at IS NULL, so the second UPDATE affects zero rows and
		// returns domain.ErrNotFound. MagicHandler.Consume
		// (internal/auth/magic.go) maps that to a 303 redirect to
		// /login?error=link_invalid — not 401 as the brief guessed. Pinning
		// the real response here.
		reused := a.Anon().Get("/login/magic/" + ml).MustRedirect()
		if loc := reused.Header.Get("Location"); !strings.Contains(loc, "link_invalid") {
			t.Fatalf("reused magic link redirected to %q, want it to contain link_invalid", loc)
		}
	})
}
