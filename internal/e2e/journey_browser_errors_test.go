// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneyBrowserErrors pins D4 and D10: a browser event lands in the
// same project as backend ones, the list filters by source and shows a badge,
// the detail shows browser and OS tags, and a redeploy with new bundle hashes
// and minified names lands in the same group.
func TestJourneyBrowserErrors(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		admin := a.Admin()
		pid := string(seed.ProjectID)
		browser := corpusEnvelope(t, "browser")
		py := corpusEnvelope(t, "python")

		a.Ingest().Envelope(seed.DSNToken, py).MustStatus(202)
		a.Ingest().Envelope(seed.DSNToken, browser).MustStatus(202)
		pyTitle := htmlText(readExpect(t, "python").Title)

		all := admin.Get("/errors?project="+pid).MustOK().Contains("TypeError", pyTitle)
		if n := strings.Count(all.Body, ">browser<"); n != 1 {
			t.Fatalf("want exactly one browser badge on the list, got %d", n)
		}
		admin.Get("/errors?project=" + pid + "&source=browser").MustOK().Contains("TypeError").NotContains(pyTitle)
		admin.Get("/errors?project=" + pid + "&source=server").MustOK().Contains(pyTitle).NotContains("TypeError")

		// Detail: tags line with browser and os, and the badge.
		var detail *apptest.Resp
		href := ""
		for _, link := range linksTo(all, "/groups/") {
			r := admin.Get(link).MustOK()
			if strings.Contains(r.Body, "TypeError") {
				detail = r
				href = link
				break
			}
		}
		if detail == nil {
			t.Fatal("no TypeError group link on the list")
		}
		detail.Contains("browser=Chrome 128.0.0", "os=macOS 14.6", ">browser<")

		// Redeploy: new hashes, new minified names, same group.
		redeploy := bytes.ReplaceAll(withFreshEventID(t, browser), []byte("index-3f2a1c.js"), []byte("index-Zq9m2xLa.js"))
		redeploy = bytes.ReplaceAll(redeploy, []byte("checkout-9b8c7d.js"), []byte("checkout-a1b2c3.js"))
		redeploy = bytes.ReplaceAll(redeploy, []byte(`"function":"t.render"`), []byte(`"function":"n.render"`))
		a.Ingest().Envelope(seed.DSNToken, redeploy).MustStatus(202)
		after := admin.Get("/errors?project=" + pid + "&source=browser").MustOK()
		if n := len(linksTo(after, "/groups/")); n != 1 {
			t.Fatalf("redeploy opened a new group: %d browser groups", n)
		}
		admin.Get(href).MustOK().Contains("2 events")
	})
}

// linksTo returns the distinct href values of anchors whose href starts with
// prefix. Resp.Select returns text, so this reads the raw body.
func linksTo(r *apptest.Resp, prefix string) []string {
	seen := map[string]bool{}
	var out []string
	for _, chunk := range strings.Split(r.Body, `href="`)[1:] {
		href, _, _ := strings.Cut(chunk, `"`)
		if strings.HasPrefix(href, prefix) && !seen[href] {
			seen[href] = true
			out = append(out, href)
		}
	}
	return out
}
