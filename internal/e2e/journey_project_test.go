// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// dsnToken pulls the ingest token out of a rendered "scheme://token@host/id"
// DSN string (project_detail.html's #dsn-field value).
func dsnToken(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("dsnToken: parse %q: %v", dsn, err)
	}
	if u.User == nil || u.User.Username() == "" {
		t.Fatalf("dsnToken: %q has no userinfo token", dsn)
	}
	return u.User.Username()
}

// TestJourneyProjectAndDSN creates a project through the real form, reads
// its DSN token off the rendered detail page, ingests with it, rotates the
// token, proves the old token is dead and the new one works.
func TestJourneyProjectAndDSN(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		adm := a.Admin()

		created := adm.PostForm("/projects", url.Values{
			"name": {"E2E Project"},
			"slug": {"e2e-project"},
		}).MustRedirect()
		loc := created.Header.Get("Location")
		if loc == "" {
			t.Fatal("project create: no Location header on redirect")
		}

		detail := adm.Get(loc).MustOK()
		dsn := detail.Attr("#dsn-field", "value")
		if dsn == "" {
			t.Fatalf("project detail %s: empty DSN (#dsn-field)", loc)
		}
		tok1 := dsnToken(t, dsn)
		if !dsnSafeRe.MatchString(tok1) || len(tok1) != 48 {
			t.Fatalf("minted server token must be 48 hex chars (DSN-safe): %q", tok1)
		}

		a.Ingest().Envelope(tok1, corpusEnvelope(t, "python")).MustStatus(http.StatusAccepted)

		adm.PostForm(loc+"/tokens/rotate", nil).MustRedirect()

		// Old token is revoked: LookupIngestToken filters on revoked_at IS
		// NULL, so the Sentry auth handler resolves it to "unknown
		// sentry_key" -> 401 (internal/ingest/sentry.go authenticate).
		a.Ingest().Envelope(tok1, corpusEnvelope(t, "python")).MustStatus(http.StatusUnauthorized)

		detail2 := adm.Get(loc).MustOK()
		dsn2 := detail2.Attr("#dsn-field", "value")
		tok2 := dsnToken(t, dsn2)
		if !dsnSafeRe.MatchString(tok2) || len(tok2) != 48 {
			t.Fatalf("rotated server token must be 48 hex chars (DSN-safe): %q", tok2)
		}
		if tok2 == tok1 {
			t.Fatal("token did not rotate: DSN unchanged after POST .../tokens/rotate")
		}

		a.Ingest().Envelope(tok2, corpusEnvelope(t, "python")).MustStatus(http.StatusAccepted)
	})
}
