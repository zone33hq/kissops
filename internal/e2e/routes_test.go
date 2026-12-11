// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

// TestEveryGETRouteRendersWithoutServerError is the route walker: every GET
// route server.go registers gets one request from the admin and one from an
// anonymous visitor, on both storage dialects. Neither may 500. A new route
// must appear in `params` (how to fill its path variables from the seed) or
// in `skip` (with a reason) — the "unfilled path variable" error is what
// forces that decision instead of letting a new route silently go unwalked.
//
// A 500 here is a real finding, not a fixture bug: report the route and the
// first line of the body, and do not add it to `skip` to make it go away.

import (
	"bytes"
	"encoding/json"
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

// routeRe is copied verbatim from internal/app/scope_leak_test.go's routeRe:
// every GET route registered on either the outer mux or the authenticated
// `protected` sub-mux.
var routeRe = regexp.MustCompile(`(?:reg|api|(?:mux|protected)\.Handle(?:Func)?)\("(GET [^"]+)"`)

func TestEveryGETRouteRendersWithoutServerError(t *testing.T) {
	src, err := os.ReadFile("../app/server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}

	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			// GET /voice/calls/{org_id}/{alert_id} short-circuits to 503
			// "not configured" when ElksCallbackSecret is empty — the
			// apptest default. Setting it here exercises the route's real
			// behavior (an HMAC signature check that fails and returns 403)
			// instead of the deployment-config early exit.
			a := apptest.New(t, apptest.WithDialect(d), apptest.WithConfig(func(cfg *app.Config) {
				cfg.ElksCallbackSecret = "walk-elks-secret"
			}))
			s := a.Seed()

			// One error group, one alert, one monitor, one status page exist
			// so detail pages have something real to render.
			groupKey := walkIngestOneError(t, a, s)
			alertID := walkOpenOneAlert(t, a, s)
			monitorID, monToken := walkCreateMonitor(t, a, s)
			statusKey := walkCreateStatusPage(t, a, s)

			params := map[string]string{
				"{id}":        string(s.ProjectID),
				"{group_key}": groupKey,
				"{key}":       statusKey,
				"{token}":     monToken,
				"{name}":      "agent-x",
				"{rkid}":      "rk_none",
				"{call_id}":   "aud_none",
				"{org_id}":    string(s.OrgID),
				"{alert_id}":  alertID,
				"{agent_id}":  "host-none",
			}
			skip := map[string]string{
				"/login/magic/{token}": "single-use token, covered by journey_auth",
				"/dl/{name}":           "binary download, covered by installer tests",
			}
			// Alerts, monitors, rotations and channels all use {id} too:
			// substitute per-prefix rather than the bare project id default.
			perPrefix := map[string]string{
				"/alerts/":    alertID,
				"/monitors/":  monitorID,
				"/rotations/": "rot_none",
				"/channels/":  string(s.ChannelID),
			}

			matches := routeRe.FindAllStringSubmatch(string(src), -1)
			if len(matches) < 40 {
				t.Fatalf("only %d GET routes found in server.go — the regex has drifted "+
					"from how routes are registered, and this guard is no longer guarding", len(matches))
			}

			for _, m := range matches {
				pattern := strings.TrimPrefix(m[1], "GET ")
				if reason, ok := skip[pattern]; ok {
					t.Logf("skip %s: %s", pattern, reason)
					continue
				}
				path := walkFill(pattern, params, perPrefix)
				if strings.Contains(path, "{") {
					t.Errorf("%s: unfilled path variable; add it to params or skip", pattern)
					continue
				}
				for _, who := range []struct {
					name string
					sess *apptest.Session
				}{{"admin", a.Admin()}, {"anon", a.Anon()}} {
					r := who.sess.Get(path)
					if r.Code >= 500 {
						t.Errorf("%s %s: %d\n%s", who.name, path, r.Code, walkTruncate(r.Body, 400))
					}
				}
			}
		})
	}
}

// TestSchemaRouteIsPublic covers what the walker cannot: it only proves the
// schema route does not 500, and a 404 or a login redirect would pass. Editors
// fetch the schema without a session, from the header `kissops-cli init` writes.
func TestSchemaRouteIsPublic(t *testing.T) {
	a := apptest.New(t)
	r := a.Anon().Get("/schema/kissops.json")
	if r.Code != http.StatusOK {
		t.Fatalf("anonymous GET /schema/kissops.json: %d, want 200\n%s", r.Code, walkTruncate(r.Body, 200))
	}
	if got := r.Header.Get("Content-Type"); got != "application/schema+json" {
		t.Errorf("Content-Type = %q, want application/schema+json", got)
	}
	if !json.Valid([]byte(r.Body)) {
		t.Error("body is not valid JSON")
	}
}

// walkFill substitutes path variables in pattern from params, applying a
// perPrefix override for "{id}" when pattern starts with one of perPrefix's
// keys (several resources — alerts, monitors, rotations, channels — all use
// {id} for their own, unrelated, entity).
func walkFill(pattern string, params, perPrefix map[string]string) string {
	path := pattern
	for prefix, id := range perPrefix {
		if strings.HasPrefix(pattern, prefix) {
			path = strings.Replace(path, "{id}", id, 1)
			break
		}
	}
	for ph, val := range params {
		path = strings.ReplaceAll(path, ph, val)
	}
	return path
}

// walkTruncate caps a response body to n bytes for a legible test failure.
func walkTruncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// walkIngestOneError POSTs the Python SDK corpus envelope through the real
// Sentry-compatible ingest endpoint and returns the group key the error
// grouped to — read directly from the corpus's expect.json rather than
// scraped off the /errors page, since the corpus fixes the SHA256 the
// canonical normalizer produces for this exact payload.
func walkIngestOneError(t *testing.T, a *apptest.App, s *apptest.Seed) string {
	t.Helper()
	raw, err := os.ReadFile("../ingest/testdata/sdk/python_error.envelope")
	if err != nil {
		t.Fatalf("walkIngestOneError: read envelope: %v", err)
	}
	a.Ingest().Envelope(s.DSNToken, raw).MustStatus(http.StatusAccepted)

	expRaw, err := os.ReadFile("../ingest/testdata/sdk/python_error.expect.json")
	if err != nil {
		t.Fatalf("walkIngestOneError: read expect.json: %v", err)
	}
	var exp struct {
		GroupHash string `json:"group_hash"`
	}
	if err := json.Unmarshal(expRaw, &exp); err != nil {
		t.Fatalf("walkIngestOneError: decode expect.json: %v", err)
	}
	if exp.GroupHash == "" {
		t.Fatal("walkIngestOneError: expect.json has an empty group_hash")
	}
	return exp.GroupHash
}

// walkOpenOneAlert mints a routing key through the real HTML flow (routing
// keys are HTML-only — there is no JSON endpoint that returns the token, so
// it has to be scraped off the project detail page, same as a human would),
// then POSTs a trigger event to /v1/alerts authenticated with that key, and
// returns the opened alert's id, read back off the /alerts list.
func walkOpenOneAlert(t *testing.T, a *apptest.App, s *apptest.Seed) string {
	t.Helper()
	a.Admin().PostForm("/projects/"+string(s.ProjectID)+"/routing-keys", url.Values{
		"name": {"walk"},
	}).MustRedirect()

	detail := a.Admin().Get("/projects/" + string(s.ProjectID)).MustOK()
	tokens := detail.Select("td.font-mono.text-xs.break-all.text-slate-400")
	if len(tokens) == 0 || tokens[0] == "" {
		t.Fatalf("walkOpenOneAlert: no routing key token found on project detail page")
	}
	rkToken := tokens[0]

	body, err := json.Marshal(map[string]string{
		"event_action": "trigger",
		"dedup_key":    "walk-alert",
		"title":        "walk alert",
		"severity":     "critical",
		"summary":      "route walker smoke alert",
	})
	if err != nil {
		t.Fatalf("walkOpenOneAlert: marshal alert body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rkToken)
	a.Anon().Do(req).MustStatus(http.StatusAccepted)

	list := a.Admin().Get("/alerts").MustOK()
	href := list.Attr(`a[href^="/alerts/"]`, "href")
	if href == "" {
		t.Fatal("walkOpenOneAlert: no alert link found on /alerts")
	}
	return strings.TrimPrefix(href, "/alerts/")
}

// walkCreateMonitor creates a cron ping monitor through the authenticated
// JSON API and returns its id and ingest token.
func walkCreateMonitor(t *testing.T, a *apptest.App, s *apptest.Seed) (id, token string) {
	t.Helper()
	resp := a.Admin().PostJSON("/api/v1/monitors", map[string]any{
		"project_id": string(s.ProjectID),
		"name":       "walk-monitor",
		"kind":       "cron",
	})
	resp.MustOK()
	var out struct {
		Monitor struct {
			ID    string `json:"ID"`
			Token string `json:"Token"`
		} `json:"monitor"`
	}
	resp.JSON(&out)
	if out.Monitor.ID == "" || out.Monitor.Token == "" {
		t.Fatalf("walkCreateMonitor: empty id/token in response: %s", resp.Body)
	}
	return out.Monitor.ID, out.Monitor.Token
}

// walkCreateStatusPage visits the admin status page (which lazily creates
// the status_pages row) and enables it publicly, then reads back the
// slug+token that make up the public {key} path segment directly from the
// store — SaveSettings only redirects, it never hands the key back in a
// response body.
func walkCreateStatusPage(t *testing.T, a *apptest.App, s *apptest.Seed) string {
	t.Helper()
	a.Admin().Get("/projects/" + string(s.ProjectID) + "/status").MustOK()
	a.Admin().PostForm("/projects/"+string(s.ProjectID)+"/status", url.Values{
		"public_enabled": {"on"},
	}).MustRedirect()

	page, err := a.C.Status.GetStatusPageByProject(a.OrgCtx(s.OrgID), s.OrgID, s.ProjectID)
	if err != nil {
		t.Fatalf("walkCreateStatusPage: GetStatusPageByProject: %v", err)
	}
	return page.Slug + "-" + page.PublicToken
}
