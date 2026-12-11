// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneySecretsVisibility pins D5 of the token-model spec: ingest
// tokens, routing-key tokens and ping tokens are shown to owners and admins
// only. Viewers see prefixes, and the JSON API blanks the fields.
func TestJourneySecretsVisibility(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		admin := a.Admin()
		a.CreateUser("viewer@example.com", "pw-viewer-123", "viewer")
		viewer := a.Login("viewer@example.com", "pw-viewer-123")
		pid := string(seed.ProjectID)

		admin.PostForm("/projects/"+pid+"/routing-keys", url.Values{"name": {"ci"}}).MustRedirect()
		admin.PostForm("/monitors", url.Values{
			"project_id": {pid}, "kind": {"cron"}, "name": {"nightly"},
			"expected_every_seconds": {"60"}, "grace_window_seconds": {"30"},
		}).MustRedirect()

		// JSON: the admin sees everything.
		var full struct {
			DSN    string `json:"dsn"`
			Tokens []struct {
				Token string `json:"token"`
			} `json:"tokens"`
		}
		admin.Get("/api/v1/projects/" + pid).MustOK().JSON(&full)
		if full.DSN == "" || len(full.Tokens) == 0 || full.Tokens[0].Token != seed.DSNToken {
			t.Fatalf("admin GET project: secrets missing: %+v", full)
		}
		// JSON: the viewer gets the shape, not the values.
		var redacted struct {
			DSN    string `json:"dsn"`
			Tokens []struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			} `json:"tokens"`
		}
		viewer.Get("/api/v1/projects/" + pid).MustOK().JSON(&redacted)
		if redacted.DSN != "" || len(redacted.Tokens) == 0 || redacted.Tokens[0].Token != "" || redacted.Tokens[0].ID == "" {
			t.Fatalf("viewer GET project: want blank secrets with ids kept, got %+v", redacted)
		}

		// JSON: routing keys. Assert by value, not by "rk_" substring — the key
		// id also starts with "rk_", so a substring check would pass even if
		// the token leaked.
		type rkJSON struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		}
		var viewerRKs struct {
			RoutingKeys []rkJSON `json:"routing_keys"`
		}
		viewer.Get("/api/v1/projects/" + pid + "/routing-keys").MustOK().JSON(&viewerRKs)
		if len(viewerRKs.RoutingKeys) == 0 || viewerRKs.RoutingKeys[0].Token != "" {
			t.Fatalf("viewer GET routing-keys: token not blanked: %+v", viewerRKs)
		}
		var adminRKs struct {
			RoutingKeys []rkJSON `json:"routing_keys"`
		}
		admin.Get("/api/v1/projects/" + pid + "/routing-keys").MustOK().JSON(&adminRKs)
		if len(adminRKs.RoutingKeys) == 0 || adminRKs.RoutingKeys[0].Token == "" {
			t.Fatalf("admin GET routing-keys: token missing: %+v", adminRKs)
		}
		rkToken := adminRKs.RoutingKeys[0].Token

		var mons struct {
			Monitors []struct {
				Name  string `json:"Name"`
				Token string `json:"Token"`
			} `json:"monitors"`
		}
		viewer.Get("/api/v1/monitors").MustOK().JSON(&mons)
		if len(mons.Monitors) == 0 || mons.Monitors[0].Token != "" {
			t.Fatalf("viewer GET monitors: token not blanked: %+v", mons)
		}
		admin.Get("/api/v1/monitors").MustOK().JSON(&mons)
		if mons.Monitors[0].Token == "" {
			t.Fatal("admin GET monitors: token missing; kissops-cli apply reads it from here")
		}
		cronToken := mons.Monitors[0].Token

		// HTML: the viewer's project page carries no token value at all.
		page := viewer.Get("/projects/" + pid).MustOK()
		page.NotContains(seed.DSNToken, rkToken, "KISSOPS_LOG_TOKEN=")
		if !strings.Contains(page.Body, "owner or admin") {
			t.Fatal("viewer project page: no hint that an admin holds the DSN")
		}
		admin.Get("/projects/" + pid).MustOK().Contains(seed.DSNToken)

		// HTML: the other three "first active token" snippet pages (Important
		// 2, D5) also gate the secret behind OrgManager — a viewer gets a
		// prefix or a hint, never the value; an admin still sees it.
		viewer.Get("/logs?project=" + pid).MustOK().NotContains(seed.DSNToken)
		viewer.Get("/backups?project=" + pid).MustOK().NotContains(seed.DSNToken)
		viewer.Get("/hosts?project=" + pid).MustOK().NotContains(seed.DSNToken)
		viewer.Get("/monitors").MustOK().NotContains(cronToken)
		admin.Get("/logs?project=" + pid).MustOK().Contains(seed.DSNToken)
		admin.Get("/backups?project=" + pid).MustOK().Contains(seed.DSNToken)
		admin.Get("/hosts?project=" + pid).MustOK().Contains(seed.DSNToken)
		admin.Get("/monitors").MustOK().Contains(cronToken)
	})
}
