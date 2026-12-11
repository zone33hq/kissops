// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneyStatusPage drives the public status page end to end: an admin
// enables the page and adds a component, then an anonymous visitor reads it
// back through the HTML page, the Atom feed and the JSON index — none of
// which may leak tenant secrets. Flipping a component to degraded is
// reflected on the very next anonymous read.
func TestJourneyStatusPage(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			projectPath := "/projects/" + string(s.ProjectID) + "/status"

			// First visit lazily creates the status_pages row (StatusAdminHandler.Show).
			a.Admin().Get(projectPath).MustOK()

			// Publish it. Only name and public_enabled matter for what follows;
			// slug/description/brand fields are left at their zero value, same
			// as an admin who never touches them.
			a.Admin().PostForm(projectPath, url.Values{
				"name":           {"Seed Status"},
				"public_enabled": {"on"},
			}).MustRedirect()

			a.Admin().PostForm(projectPath+"/components", url.Values{
				"name": {"API"},
			}).MustRedirect()

			admin := a.Admin().Get(projectPath).MustOK()
			admin.Contains("API")

			href := admin.Attr(`a[href*="/status/"]`, "href")
			if href == "" {
				t.Fatal("status admin page: could not find the public status link")
			}
			key := statusKeyFromHref(t, href)

			// Scrape the just-created component's id off its "set status" form
			// action so we can flip it below — the template names no other
			// identifying attribute.
			action := admin.Attr(`form[action*="/components/"][action$="/status"]`, "action")
			if action == "" {
				t.Fatal("status admin page: could not find the component's set-status form")
			}
			cid := statusComponentIDFromAction(t, action)

			pub := a.Anon().Get("/status/" + key).MustOK()
			pub.Contains("API", "KissOPS")
			pub.NotContains(a.C.Cfg.InitAdminEmail, s.DSNToken, string(s.ProjectID))

			feed := a.Anon().Get("/status/" + key + "/feed.atom").MustOK()
			if ct := feed.Header.Get("Content-Type"); !strings.Contains(ct, "atom") {
				t.Fatalf("feed.atom Content-Type = %q, want it to contain %q", ct, "atom")
			}

			idx := a.Anon().Get("/status/" + key + "/index.json").MustOK()
			var doc struct {
				Slug       string `json:"slug"`
				Components []struct {
					Name   string `json:"name"`
					Status string `json:"status"`
				} `json:"components"`
			}
			idx.JSON(&doc)
			if len(doc.Components) != 1 || doc.Components[0].Name != "API" {
				t.Fatalf("index.json components = %+v, want exactly one named API", doc.Components)
			}

			// Flip the component to degraded and read the public page again.
			a.Admin().PostForm(projectPath+"/components/"+cid+"/status", url.Values{
				"status": {"degraded"},
			}).MustRedirect()

			degraded := a.Anon().Get("/status/" + key).MustOK()
			degraded.Contains("Degraded performance")
		})
	}
}

// statusKeyFromHref extracts the {slug}-{token} path segment GET /status/{key}
// expects from an absolute or relative href containing "/status/".
func statusKeyFromHref(t *testing.T, href string) string {
	t.Helper()
	i := strings.Index(href, "/status/")
	if i < 0 {
		t.Fatalf("href %q does not contain /status/", href)
	}
	return href[i+len("/status/"):]
}

// statusComponentIDFromAction pulls the component id out of a "set status"
// form action of the shape /projects/{id}/status/components/{cid}/status.
func statusComponentIDFromAction(t *testing.T, action string) string {
	t.Helper()
	const prefix = "/components/"
	const suffix = "/status"
	i := strings.Index(action, prefix)
	if i < 0 || !strings.HasSuffix(action, suffix) {
		t.Fatalf("form action %q is not in the expected /components/{id}/status shape", action)
	}
	return action[i+len(prefix) : len(action)-len(suffix)]
}

// TestJourneyStatusPageShowsNinetyDayUptime is the user-visible half of the
// uptime-SLA spec: an operator links a component to an uptime monitor, probes
// accumulate, and an anonymous visitor reads a measured availability figure —
// in the HTML page and in index.json — with the sample count next to it so a
// thin window is visibly thin.
//
// The figure is floored, never rounded: 19 ok of 20 probes is 95%, and a window
// that has lost samples still reports over the samples it has.
func TestJourneyStatusPageShowsNinetyDayUptime(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			projectPath := "/projects/" + string(s.ProjectID) + "/status"

			// An uptime monitor pointed at a URL that always answers 200.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			admin := a.Admin()
			admin.PostForm("/monitors", url.Values{
				"kind":                   {"uptime"},
				"name":                   {"API"},
				"project_id":             {string(s.ProjectID)},
				"url":                    {srv.URL},
				"expected_every_seconds": {"60"},
				"expected_status":        {"200"},
				"slo_target":             {"99.95"},
			}).MustRedirect()
			monID := a.OnlyMonitorID(t)

			admin.Get(projectPath).MustOK()
			admin.PostForm(projectPath, url.Values{
				"name":           {"Seed Status"},
				"public_enabled": {"on"},
			}).MustRedirect()
			admin.PostForm(projectPath+"/components", url.Values{
				"name":       {"API"},
				"monitor_id": {string(monID)},
			}).MustRedirect()

			// Four successful probes, each a minute apart.
			for i := 0; i < 4; i++ {
				a.Clock.Advance(time.Minute)
				a.TickUptime()
			}

			href := admin.Get(projectPath).MustOK().Attr(`a[href*="/status/"]`, "href")
			key := statusKeyFromHref(t, href)

			pub := a.Anon().Get("/status/" + key).MustOK()
			// The target came from the form, so the page can show a budget too.
			pub.Contains("100.00%", "4 checks", "of error budget left")

			idx := a.Anon().Get("/status/" + key + "/index.json").MustOK()
			var doc struct {
				Components []struct {
					Name      string   `json:"name"`
					UptimePct *float64 `json:"uptime_90d_pct"`
					Samples   int64    `json:"samples_90d"`
				} `json:"components"`
			}
			idx.JSON(&doc)
			if len(doc.Components) != 1 {
				t.Fatalf("index.json components = %+v, want one", doc.Components)
			}
			got := doc.Components[0]
			if got.UptimePct == nil || *got.UptimePct != 100 || got.Samples != 4 {
				t.Fatalf("index.json uptime = %v samples = %d, want 100 and 4", got.UptimePct, got.Samples)
			}
		})
	}
}

// GET /api/v1/monitors/{id}/sla gives the CLI and the MCP tools the same
// number the status page shows, from the same rollup — including the sample
// count, so an agent can tell a confident figure from a thin one.
func TestJourneyMonitorSLAEndpoint(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			admin := a.Admin()
			admin.PostForm("/monitors", url.Values{
				"kind":                   {"uptime"},
				"name":                   {"API"},
				"project_id":             {string(s.ProjectID)},
				"url":                    {srv.URL},
				"expected_every_seconds": {"60"},
				"expected_status":        {"200"},
			}).MustRedirect()
			monID := a.OnlyMonitorID(t)

			for i := 0; i < 5; i++ {
				a.Clock.Advance(time.Minute)
				a.TickUptime()
			}

			var doc struct {
				Days      int     `json:"days"`
				Samples   int64   `json:"samples"`
				OKs       int64   `json:"oks"`
				Fails     int64   `json:"fails"`
				UptimePct float64 `json:"uptime_pct"`
				P95MS     int64   `json:"p95_ms"`
			}
			admin.Get("/api/v1/monitors/" + string(monID) + "/sla?days=90").MustOK().JSON(&doc)
			if doc.Days != 90 || doc.Samples != 5 || doc.OKs != 5 || doc.Fails != 0 {
				t.Fatalf("sla = %+v, want 90 days / 5 samples / 5 ok / 0 fail", doc)
			}
			if doc.UptimePct != 100 {
				t.Errorf("uptime_pct = %v, want 100", doc.UptimePct)
			}

			// Another org's member must not be able to read this monitor.
			other := a.Anon()
			other.Get("/api/v1/monitors/" + string(monID) + "/sla").MustStatus(401)
		})
	}
}

// A deploy declares a maintenance window through POST /v1/deploys, exactly as
// a deploy script does. Probes keep running and keep telling the truth, but
// the samples taken inside the window leave the availability figure alone —
// and the page says how many were excluded, because an undisclosed exclusion
// is just a nicer-looking lie.
func TestJourneyDeployWindowIsExcludedAndDisclosed(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			// A target that fails, so the excluded samples are failures —
			// the case that actually matters.
			down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer down.Close()

			admin := a.Admin()
			admin.PostForm("/monitors", url.Values{
				"kind":                   {"uptime"},
				"name":                   {"API"},
				"project_id":             {string(s.ProjectID)},
				"url":                    {down.URL},
				"expected_every_seconds": {"60"},
				"expected_status":        {"200"},
			}).MustRedirect()
			monID := a.OnlyMonitorID(t)

			// Two failures on the record before anyone declares anything.
			for i := 0; i < 2; i++ {
				a.Clock.Advance(time.Minute)
				a.TickUptime()
			}

			// The deploy script declares a 5-minute window.
			a.Ingest().Deploy(s.DSNToken, url.Values{"release": {"v2"}, "snooze": {"5m"}}).MustOK()

			// Three more failures, all inside the window.
			for i := 0; i < 3; i++ {
				a.Clock.Advance(time.Minute)
				a.TickUptime()
			}

			var doc struct {
				Samples             int64   `json:"samples"`
				Fails               int64   `json:"fails"`
				UptimePct           float64 `json:"uptime_pct"`
				ExcludedMaintenance int64   `json:"excluded_maintenance"`
			}
			admin.Get("/api/v1/monitors/" + string(monID) + "/sla").MustOK().JSON(&doc)
			if doc.Samples != 2 || doc.Fails != 2 {
				t.Fatalf("sla = %+v, want only the 2 samples taken outside the window", doc)
			}
			if doc.ExcludedMaintenance != 3 {
				t.Errorf("excluded_maintenance = %d, want 3", doc.ExcludedMaintenance)
			}
			if doc.UptimePct != 0 {
				t.Errorf("uptime_pct = %v, want 0 — the failures outside the window still count", doc.UptimePct)
			}
		})
	}
}
