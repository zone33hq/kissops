// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// browserPost sends a Sentry envelope the way @sentry/browser does: key in
// the query string, text/plain body, and an Origin header.
func browserPost(a *apptest.App, key, origin string, raw []byte) *apptest.Resp {
	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/?sentry_key="+key+"&sentry_version=7", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return a.Anon().Do(req)
}

func bearer(a *apptest.App, method, path, token, body string) *apptest.Resp {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return a.Anon().Do(req)
}

// TestJourneyPublicDSN pins D1–D3 of the token-model spec end to end: a
// public DSN posts error events with CORS, is refused everywhere else, honours
// its origin allowlist and rate limit; a server DSN presented by a browser is
// refused, recorded, shown as a banner and raised as a warning alert that
// rotation resolves.
func TestJourneyPublicDSN(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		admin := a.Admin()
		pid := string(seed.ProjectID)
		browserEnv := corpusEnvelope(t, "browser")

		// --- create a public DSN through the real form and read it back ---
		admin.PostForm("/projects/"+pid+"/public-keys", url.Values{"name": {"web"}, "origins": {""}}).MustRedirect()
		page := admin.Get("/projects/" + pid).MustOK()
		pubDSN := page.Attr(".public-dsn-field", "value")
		if pubDSN == "" || !strings.Contains(pubDSN, "@") {
			t.Fatalf("no public DSN rendered: %q", pubDSN)
		}
		pubKey := dsnToken(t, pubDSN)
		if !strings.HasPrefix(pubKey, "pub_") {
			t.Fatalf("public token must carry the pub_ prefix: %q", pubKey)
		}
		if rest := strings.TrimPrefix(pubKey, "pub_"); !dsnSafeRe.MatchString(rest) || len(rest) != 40 {
			t.Fatalf("public token must be pub_ + 40 hex chars (DSN-safe): %q", pubKey)
		}

		// --- it posts an event, with CORS, and only events ---
		r := browserPost(a, pubKey, "https://shop.example", browserEnv).MustStatus(http.StatusAccepted)
		if r.Header.Get("Access-Control-Allow-Origin") == "" || r.Header.Get("Vary") != "Origin" {
			t.Fatalf("CORS headers missing: %v", r.Header)
		}
		admin.Get("/errors?project=" + pid).MustOK().Contains("TypeError")

		// --- refused on every other ingest route ---
		bearer(a, http.MethodPost, "/v1/logs/app", pubKey, `{"events":[{"ts":"2026-09-13T10:00:00Z","level":"info","raw":"x"}]}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/alerts", pubKey, `{"title":"forged","severity":"critical","dedup_key":"k"}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/ping/nightly", pubKey, "").MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/backup/schedule", pubKey, `{"source":"s","expected_every_seconds":3600,"grace_window_seconds":60}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/agent/metrics", pubKey, `{}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/backup/report", pubKey, `{}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/agent/hardware", pubKey, `{}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/agent/inventory", pubKey, `{}`).MustStatus(http.StatusUnauthorized).Contains("public token")
		bearer(a, http.MethodPost, "/v1/backup/inventory", pubKey, `{}`).MustStatus(http.StatusUnauthorized).Contains("public token")

		// --- Critical 1: the three "first active token" snippet pages must
		// never poison their install snippet with this public key; they must
		// keep showing the server DSN ---
		admin.Get("/logs?project=" + pid).MustOK().NotContains(pubKey).Contains(seed.DSNToken)
		admin.Get("/backups?project=" + pid).MustOK().NotContains(pubKey).Contains(seed.DSNToken)
		admin.Get("/hosts?project=" + pid).MustOK().NotContains(pubKey).Contains(seed.DSNToken)

		// --- origin allowlist ---
		tid := page.Attr("form[action$='/origins']", "action")
		tid = strings.TrimSuffix(strings.TrimPrefix(tid, "/projects/"+pid+"/public-keys/"), "/origins")
		admin.PostForm("/projects/"+pid+"/public-keys/"+tid+"/origins", url.Values{"origins": {"https://shop.example"}}).MustRedirect()
		browserPost(a, pubKey, "https://evil.example", withFreshEventID(t, browserEnv)).MustStatus(http.StatusForbidden)
		browserPost(a, pubKey, "https://shop.example", withFreshEventID(t, browserEnv)).MustStatus(http.StatusAccepted)

		// --- server DSN from a browser: refused, recorded, alerted ---
		browserPost(a, seed.DSNToken, "https://shop.example", browserEnv).MustStatus(http.StatusUnauthorized).
			Contains("server DSN used from a browser: create a public DSN in the project page")
		// The same token from a backend SDK is untouched.
		a.Ingest().Envelope(seed.DSNToken, corpusEnvelope(t, "python")).MustStatus(http.StatusAccepted)
		admin.Get("/projects/"+pid).MustOK().Contains("Your server DSN was sent from a browser", "https://shop.example")

		a.TickEvaluator()
		admin.Get("/alerts").MustOK().Contains("Server DSN used from a browser")

		// Rotation resolves it: the banner goes, the alert clears on the next tick.
		admin.PostForm("/projects/"+pid+"/tokens/rotate", nil).MustRedirect()
		admin.Get("/projects/" + pid).MustOK().NotContains("Your server DSN was sent from a browser")
		a.TickEvaluator()
		var open struct {
			Alerts []struct {
				Title string `json:"title"`
			} `json:"alerts"`
		}
		admin.Get("/api/v1/alerts?status=open").MustOK().JSON(&open)
		for _, al := range open.Alerts {
			if strings.Contains(al.Title, "Server DSN used from a browser") {
				t.Fatalf("dsn_exposed alert still open after rotation: %+v", open.Alerts)
			}
		}
		// The public key survived the rotation.
		browserPost(a, pubKey, "https://shop.example", withFreshEventID(t, browserEnv)).MustStatus(http.StatusAccepted)

		// --- rate limit: the 121st event in a minute is refused with backoff headers ---
		//
		// Three posts on this public key already succeeded above (the first
		// event, the allowlisted one, and the post-rotation one), consuming
		// three of the 120-per-minute budget; the 403 against evil.example
		// never reached the limiter (origin is checked first). So this loop's
		// own 118th post (i == 117) is the 121st post overall and is the
		// first one that must be refused.
		admin.PostForm("/projects/"+pid+"/public-keys/"+tid+"/origins", url.Values{"origins": {""}}).MustRedirect()
		var last *apptest.Resp
		for i := 0; i < 121; i++ {
			last = browserPost(a, pubKey, "https://shop.example", withFreshEventID(t, browserEnv))
			if i < 117 && last.Code != http.StatusAccepted {
				t.Fatalf("event %d: want 202, got %d", i+1, last.Code)
			}
		}
		if last.Code != http.StatusTooManyRequests || last.Header.Get("X-Sentry-Rate-Limits") != "60:error:key" || last.Header.Get("Retry-After") != "60" {
			t.Fatalf("121st event: want 429 with backoff headers, got %d %v", last.Code, last.Header)
		}
		if last.Header.Get("Access-Control-Expose-Headers") != "X-Sentry-Rate-Limits, Retry-After" {
			t.Fatalf("429 must still expose the backoff headers to the browser, got %v", last.Header)
		}

		// --- revoke: the key is dead ---
		admin.PostForm("/projects/"+pid+"/public-keys/"+tid+"/revoke", nil).MustRedirect()
		browserPost(a, pubKey, "https://shop.example", withFreshEventID(t, browserEnv)).MustStatus(http.StatusUnauthorized)

		// --- JSON shape: public keys are listed apart from server tokens, visible to viewers ---
		a.CreateUser("viewer@example.com", "pw-viewer-123", "viewer")
		// A typed struct, not map[string]any: a missing "token" key would
		// decode a map lookup to a nil interface, and nil == "" is false, so
		// the emptiness check below would silently pass on the very bug it
		// exists to catch.
		type tokenView struct {
			Token string `json:"token"`
			Kind  string `json:"kind"`
		}
		var got struct {
			DSN        string      `json:"dsn"`
			Tokens     []tokenView `json:"tokens"`
			PublicKeys []tokenView `json:"public_keys"`
		}
		a.Login("viewer@example.com", "pw-viewer-123").Get("/api/v1/projects/" + pid).MustOK().JSON(&got)
		if got.DSN != "" || len(got.PublicKeys) != 1 || got.PublicKeys[0].Token == "" || got.PublicKeys[0].Kind != "public" {
			t.Fatalf("viewer JSON: server DSN must be blank and the public key visible: %+v", got)
		}
		for _, tk := range got.Tokens {
			if tk.Kind != "server" {
				t.Fatalf("tokens[] must hold server tokens only: %+v", got.Tokens)
			}
		}
	})
}
