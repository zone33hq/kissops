// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneyCSRF pins hardening D6: cookie-authenticated writes refuse
// cross-site browser requests, bearer and header-less clients pass, and the
// ingest doors are untouched.
func TestJourneyCSRF(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		admin := a.Admin()
		form := url.Values{"duration": {"30m"}}
		path := "/projects/" + string(a.Seed().ProjectID) + "/snooze"

		cross := httptestForm(path, form)
		cross.Header.Set("Sec-Fetch-Site", "cross-site")
		admin.Do(cross).MustStatus(http.StatusForbidden).Contains("cross-origin request rejected")

		same := httptestForm(path, form)
		same.Header.Set("Sec-Fetch-Site", "same-origin")
		if r := admin.Do(same); r.Code == http.StatusForbidden {
			t.Fatalf("same-origin refused: %s", r.Body)
		}

		evil := httptestForm(path, form)
		evil.Header.Set("Origin", "https://evil.example")
		admin.Do(evil).MustStatus(http.StatusForbidden)

		// No browser headers at all: a CLI or curl. Passes.
		if r := admin.PostForm(path, form); r.Code == http.StatusForbidden {
			t.Fatalf("header-less POST refused: %s", r.Body)
		}

		// A bearer-authenticated machine client hitting an api()-wrapped route
		// with no browser headers passes; the same token presented by a
		// browser (Sec-Fetch-Site set) is still refused — a browser holding a
		// bearer token is still a browser.
		var minted struct {
			Token string `json:"token"`
		}
		admin.PostJSON("/api/v1/apikeys", map[string]string{"name": "ci"}).MustOK().JSON(&minted)
		if minted.Token == "" {
			t.Fatal("admin mint returned no token")
		}
		monBody := `{"project_id":"` + string(a.Seed().ProjectID) + `","name":"csrf-bearer-probe","kind":"cron"}`

		bearerOK := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", strings.NewReader(monBody))
		bearerOK.Header.Set("Authorization", "Bearer "+minted.Token)
		bearerOK.Header.Set("Content-Type", "application/json")
		if r := a.Anon().Do(bearerOK); r.Code == http.StatusForbidden {
			t.Fatalf("bearer create monitor refused: %s", r.Body)
		} else {
			r.NotContains("cross-origin request rejected")
		}

		bearerCrossSite := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", strings.NewReader(monBody))
		bearerCrossSite.Header.Set("Authorization", "Bearer "+minted.Token)
		bearerCrossSite.Header.Set("Content-Type", "application/json")
		bearerCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
		a.Anon().Do(bearerCrossSite).MustStatus(http.StatusForbidden).Contains("cross-origin request rejected")

		// The login door itself is protected too.
		login := httptestForm("/login", url.Values{"email": {"admin@example.com"}, "password": {"test-pass-12345"}})
		login.Header.Set("Sec-Fetch-Site", "cross-site")
		a.Anon().Do(login).MustStatus(http.StatusForbidden)

		// Ingest is not: a browser SDK posts cross-origin by design, and the
		// answer must be the auth error, never the CSRF one.
		store := httptest.NewRequest(http.MethodPost, "/api/"+string(a.Seed().ProjectID)+"/store/", strings.NewReader("{}"))
		store.Header.Set("Origin", "https://customer-site.example")
		store.Header.Set("Sec-Fetch-Site", "cross-site")
		a.Anon().Do(store).MustStatus(http.StatusUnauthorized)
	})
}
