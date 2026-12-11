// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package e2e_test drives the real HTTP handler through the internal/apptest
// fixture, in-process, on both storage dialects. Every journey test lives in
// this package; this file holds the pieces shared across journeys.
package e2e_test

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
)

// dsnSafeRe matches the DSN-safe hex alphabet every minted ingest token
// (server or public) must use. @sentry/core's DSN parser accepts only \w+
// for the key portion of the DSN, so base64url's "-" fails it with "Invalid
// Sentry Dsn" — hex is the alphabet every Sentry SDK's regex accepts, and
// the one domain.NewTokenValue mints. Callers additionally check length:
// 48 chars for a server token, 40 after the pub_ prefix for a public one.
var dsnSafeRe = regexp.MustCompile(`^[0-9a-f]+$`)

// forEachDialect runs fn as a subtest per apptest.Dialects() entry — SQLite
// always, Postgres only when KISSOPS_TEST_PG_URL is set (apptest.New skips it
// otherwise). Every journey test in this package is driven through this, so
// both dialects stay covered without each journey repeating the loop.
func forEachDialect(t *testing.T, fn func(t *testing.T, a *apptest.App)) {
	t.Helper()
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			fn(t, apptest.New(t, apptest.WithDialect(d)))
		})
	}
}

// forEachDialectSaaS is forEachDialect for journeys that need
// DEPLOY_MODE=saas: both dialects, with the container built as a SaaS
// instance regardless of storage engine. A real boot (cmd/kissops's LoadConfig)
// refuses saas on SQLite — no row-level security to enforce tenant isolation
// — but apptest builds app.Config by hand and calls app.Build directly,
// skipping LoadConfig's combination rules the same way it already skips
// every other one, so this exercises the org-switcher's own application
// logic on SQLite too, cheaply, while the RLS-specific assertions still run
// only where Postgres actually is.
func forEachDialectSaaS(t *testing.T, fn func(t *testing.T, a *apptest.App)) {
	t.Helper()
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			fn(t, apptest.New(t, apptest.WithDialect(d), apptest.WithConfig(func(cfg *app.Config) {
				cfg.DeployMode = "saas"
			})))
		})
	}
}

// corpusEnvelope reads the captured Sentry-protocol envelope for sdk (one of
// "python", "node", "go", "ruby") from the shared SDK corpus in
// internal/ingest/testdata/sdk — the same fixture internal/ingest's own
// corpus_test.go parses directly, so a journey posting this through the real
// HTTP ingest endpoint is exercising the identical bytes that corpus test
// pins at the parser level.
func corpusEnvelope(t *testing.T, sdk string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../ingest/testdata/sdk/" + sdk + "_error.envelope")
	if err != nil {
		t.Fatalf("corpusEnvelope(%q): %v", sdk, err)
	}
	return raw
}

// corpusExpect mirrors internal/ingest/corpus_test.go's own corpusExpect —
// duplicated rather than imported because that one is unexported in an
// internal test package. Field tags match the *_error.expect.json keys
// exactly (group_hash, title, culprit, platform, frames_count, exc_type,
// exc_value); this is the pinned oracle for what the real ingest handler
// must produce for a given SDK's real envelope.
type corpusExpect struct {
	GroupHash   string `json:"group_hash"`
	Title       string `json:"title"`
	Culprit     string `json:"culprit"`
	Platform    string `json:"platform"`
	FramesCount int    `json:"frames_count"`
	ExcType     string `json:"exc_type"`
	ExcValue    string `json:"exc_value"`
}

// readExpect reads and decodes the *_error.expect.json fixture for sdk.
func readExpect(t *testing.T, sdk string) corpusExpect {
	t.Helper()
	raw, err := os.ReadFile("../ingest/testdata/sdk/" + sdk + "_error.expect.json")
	if err != nil {
		t.Fatalf("readExpect(%q): %v", sdk, err)
	}
	var exp corpusExpect
	if err := json.Unmarshal(raw, &exp); err != nil {
		t.Fatalf("readExpect(%q): decode: %v", sdk, err)
	}
	return exp
}

// htmlText renders s the way html/template's default text-node escaper
// would (html.EscapeString matches it for the &<>'" set). Several corpus
// titles carry a literal apostrophe (Python's "'missing'", Ruby's
// "undefined method 'name' for nil") that html/template renders as "&#39;"
// wherever it lands in page text, so a raw Contains(exp.Title) against the
// rendered body fails even though the value is correct — assert against
// htmlText(exp.Title) instead.
func htmlText(s string) string { return html.EscapeString(s) }

// httptestForm builds a form POST request the way Session.PostForm does, for
// callers that need to set extra headers before Session.Do.
func httptestForm(path string, form url.Values) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}
