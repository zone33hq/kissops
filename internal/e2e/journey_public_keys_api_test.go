// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

func TestJourneyPublicKeysAPI(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		admin := a.Admin()
		a.CreateUser("viewer@example.com", "pw-viewer-123", "viewer")
		viewer := a.Login("viewer@example.com", "pw-viewer-123")
		base := "/api/v1/projects/" + string(seed.ProjectID) + "/public-keys"

		type key struct {
			ID             string  `json:"id"`
			Name           string  `json:"name"`
			Token          string  `json:"token"`
			Kind           string  `json:"kind"`
			AllowedOrigins string  `json:"allowed_origins"`
			RevokedAt      *string `json:"revoked_at"`
		}
		var created struct {
			PublicKey key `json:"public_key"`
		}
		viewer.PostJSON(base, map[string]string{"name": "kissops:browser"}).MustStatus(http.StatusForbidden)
		admin.PostJSON(base, map[string]string{"name": "kissops:browser", "allowed_origins": "https://shop.example"}).MustStatus(http.StatusCreated).JSON(&created)
		k := created.PublicKey
		if k.Kind != "public" || !strings.HasPrefix(k.Token, "pub_") || k.AllowedOrigins != "https://shop.example" || k.Name != "kissops:browser" {
			t.Fatalf("created: %+v", k)
		}

		admin.PostJSON(base, map[string]string{"name": "bad", "allowed_origins": "app.example.com"}).MustStatus(http.StatusBadRequest)

		put := httptest.NewRequest(http.MethodPut, base+"/"+k.ID, strings.NewReader(`{"allowed_origins":"*.example.com"}`))
		put.Header.Set("Content-Type", "application/json")
		admin.Do(put).MustOK()

		var listed struct {
			PublicKeys []key `json:"public_keys"`
		}
		viewer.Get(base).MustOK().JSON(&listed) // public keys are visible to every member
		if len(listed.PublicKeys) != 1 || listed.PublicKeys[0].AllowedOrigins != "*.example.com" || listed.PublicKeys[0].Token == "" {
			t.Fatalf("listed: %+v", listed)
		}

		del := httptest.NewRequest(http.MethodDelete, base+"/"+k.ID, nil)
		admin.Do(del).MustStatus(http.StatusNoContent)
		admin.Get(base).MustOK().JSON(&listed)
		if listed.PublicKeys[0].RevokedAt == nil {
			t.Fatal("revoked key must be listed with revoked_at set")
		}
		// A server token id through the public-keys route is a 404, never a revoke.
		var proj struct {
			Tokens []struct{ ID string } `json:"tokens"`
		}
		admin.Get("/api/v1/projects/" + string(seed.ProjectID)).MustOK().JSON(&proj)
		del = httptest.NewRequest(http.MethodDelete, base+"/"+proj.Tokens[0].ID, nil)
		admin.Do(del).MustStatus(http.StatusNotFound)
		a.Ingest().Envelope(seed.DSNToken, corpusEnvelope(t, "python")).MustStatus(http.StatusAccepted)
	})
}
