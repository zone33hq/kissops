// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// TestPublicStatusPageRendersItsComponents covers the handoff every pre-auth
// route has to make and this one does not.
//
// A public status page is resolved by slug on the privileged pool, because an
// anonymous visitor carries no session and therefore no org — Sys() is right
// there. But resolving the page is only the first query. Everything after it —
// the components, their monitors, the 90-day history — is ordinary tenant data
// read from the app pool, and the app pool takes its scope from the request
// context, which for an anonymous visitor is still unbound.
//
// So on Postgres the page renders with its name and description and no
// components at all: app.org_id is empty, the policy matches nothing, and the
// handler cheerfully renders the empty slice. Fail-closed, so nothing leaks —
// but the feature is silently broken, and only on the engine that has RLS.
//
// The ingest handlers all re-bind (tenant.With(r.Context(), tok.OrgID)) the
// moment their token yields an org. loadPage never does.
func TestPublicStatusPageRendersItsComponents(t *testing.T) {
	c, srv := newPGApp(t, Config{})
	ctx := tenant.With(context.Background(), "self")
	now := time.Now().UTC()

	projects, err := c.Meta.ListProjects(ctx, "self")
	if err != nil || len(projects) == 0 {
		t.Fatalf("bootstrap project: %v (%d projects)", err, len(projects))
	}
	proj := projects[0]

	const token = "0123456789abcdef0123456789abcdef01234567"
	page := &domain.StatusPage{
		ID: "sp_1", OrgID: "self", ProjectID: proj.ID,
		Slug: "acme", Name: "Acme Status", Description: "how we are doing",
		PublicEnabled: true, PublicToken: token, CreatedAt: now, UpdatedAt: now,
	}
	if err := c.Status.CreateStatusPage(ctx, page); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}
	const componentName = "Checkout API"
	if err := c.Status.CreateComponent(ctx, &domain.StatusComponent{
		ID: "sc_1", OrgID: "self", StatusPageID: page.ID,
		Name: componentName, Position: 1,
		StatusMode: domain.StatusModeManual, CurrentStatus: domain.StatusOperational,
		CurrentStatusSetAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateComponent: %v", err)
	}

	// Anonymous, exactly as a visitor arrives: no session cookie, no org.
	req := httptest.NewRequest(http.MethodGet, "/status/acme-"+token, nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET the public status URL = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Acme Status") {
		t.Errorf("page name missing from the response — the page itself did not resolve")
	}
	if !strings.Contains(body, componentName) {
		t.Errorf("component %q is missing from the public status page — "+
			"the components were read on the app pool with no tenant bound, "+
			"so row-level security returned nothing", componentName)
	}
}

// Capability URLs. The slug used to be the whole of the address and defaulted
// to the project's own name, so every status page on an install was reachable
// by guessing "web", "api" or "shop". The token is the authorisation now.

// statusFixture seeds one public page with a known token and returns it.
func statusFixture(t *testing.T) (*http.Server, string) {
	t.Helper()
	c, srv := newPGApp(t, Config{})
	ctx := tenant.With(context.Background(), "self")
	now := time.Now().UTC()

	projects, err := c.Meta.ListProjects(ctx, "self")
	if err != nil || len(projects) == 0 {
		t.Fatalf("bootstrap project: %v", err)
	}
	const token = "abcdef0123456789abcdef0123456789abcdef01"
	if err := c.Status.CreateStatusPage(ctx, &domain.StatusPage{
		ID: "sp_1", OrgID: "self", ProjectID: projects[0].ID,
		Slug: "acme", Name: "Acme Status", PublicEnabled: true, PublicToken: token,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}
	return srv, token
}

func getPublic(srv *http.Server, url string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, url, nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

// TestPublicStatusPageRequiresTheToken is the point of the whole change: the
// readable half of the URL must not be enough on its own.
func TestPublicStatusPageRequiresTheToken(t *testing.T) {
	srv, token := statusFixture(t)

	if rec := getPublic(srv, "/status/acme-"+token); rec.Code != http.StatusOK {
		t.Fatalf("the real URL returned %d, want 200", rec.Code)
	}
	// The old address, which is what an enumeration attempt looks like.
	if rec := getPublic(srv, "/status/acme"); rec.Code != http.StatusNotFound {
		t.Errorf("the bare slug returned %d, want 404 — the page is still guessable", rec.Code)
	}
	if rec := getPublic(srv, "/status/acme-ffffffffffffffffffffffffffffffffffffffff"); rec.Code != http.StatusNotFound {
		t.Errorf("a wrong token returned %d, want 404", rec.Code)
	}
}

// TestPublicStatusPageStaleSlugRedirects keeps shared links working across a
// rename while refusing to serve the page under a name that is not its own.
// A 404 here would break every link the moment someone edited the title;
// ignoring the slug would let anyone present the page as whoever they liked.
func TestPublicStatusPageStaleSlugRedirects(t *testing.T) {
	srv, token := statusFixture(t)

	rec := getPublic(srv, "/status/some-old-name-"+token)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("stale slug returned %d, want 301", rec.Code)
	}
	if got, want := rec.Header().Get("Location"), "/status/acme-"+token; got != want {
		t.Errorf("redirected to %q, want %q", got, want)
	}
}

// TestPublicStatusPageRespectsTheEnabledSwitch — a draft page must not be
// served even to someone holding its token, and must 404 rather than 403 so
// that the response says nothing about whether the page exists.
func TestPublicStatusPageRespectsTheEnabledSwitch(t *testing.T) {
	c, srv := newPGApp(t, Config{})
	ctx := tenant.With(context.Background(), "self")
	now := time.Now().UTC()
	projects, _ := c.Meta.ListProjects(ctx, "self")
	const token = "1234567890123456789012345678901234567890"
	if err := c.Status.CreateStatusPage(ctx, &domain.StatusPage{
		ID: "sp_draft", OrgID: "self", ProjectID: projects[0].ID,
		Slug: "draft", Name: "Draft", PublicEnabled: false, PublicToken: token,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}
	if rec := getPublic(srv, "/status/draft-"+token); rec.Code != http.StatusNotFound {
		t.Errorf("a draft page returned %d to a token holder, want 404", rec.Code)
	}
}

// TestPublicStatusPageIsUnlisted covers the two headers that decide whether a
// capability URL stays a capability.
//
// Without noindex the URL reaches a search index the first time anyone links
// it. Without a referrer policy, every outbound click from the page — a link
// in an incident note — sends the token to that site in the Referer header.
// Both are one line, and both are the difference between unlisted and unlisted
// in theory.
func TestPublicStatusPageIsUnlisted(t *testing.T) {
	srv, token := statusFixture(t)

	for _, path := range []string{
		"/status/acme-" + token,
		"/status/acme-" + token + "/index.json",
		"/status/acme-" + token + "/feed.atom",
	} {
		t.Run(path, func(t *testing.T) {
			rec := getPublic(srv, path)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("X-Robots-Tag"); !strings.Contains(got, "noindex") {
				t.Errorf("X-Robots-Tag = %q, want noindex — the URL will be crawled", got)
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Errorf("Referrer-Policy = %q, want no-referrer — outbound clicks leak the token", got)
			}
		})
	}
}

// TestRegeneratingTheLinkInvalidatesTheOldOne is the reason the control sits
// behind a confirm. Regeneration is how you respond to a link having escaped —
// forwarded to the wrong list, pasted in a public channel — so the old URL has
// to stop working, immediately and completely.
func TestRegeneratingTheLinkInvalidatesTheOldOne(t *testing.T) {
	c, srv := newPGApp(t, Config{})
	ctx := tenant.With(context.Background(), "self")
	now := time.Now().UTC()
	projects, _ := c.Meta.ListProjects(ctx, "self")
	proj := projects[0]

	const oldToken = "aaaabbbbccccddddeeeeffff0000111122223333"
	if err := c.Status.CreateStatusPage(ctx, &domain.StatusPage{
		ID: "sp_1", OrgID: "self", ProjectID: proj.ID,
		Slug: "acme", Name: "Acme Status", PublicEnabled: true, PublicToken: oldToken,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}
	if rec := getPublic(srv, "/status/acme-"+oldToken); rec.Code != http.StatusOK {
		t.Fatalf("the original URL returned %d, want 200", rec.Code)
	}

	// Through the real route, as the owner would click it.
	sess := loginFor(t, srv, "admin@example.com", "test-pass-12345")
	req := httptest.NewRequest(http.MethodPost,
		"/projects/"+string(proj.ID)+"/status/regenerate-link", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("regenerate returned %d, want 303", rec.Code)
	}

	if rec := getPublic(srv, "/status/acme-"+oldToken); rec.Code != http.StatusNotFound {
		t.Errorf("the old URL still returned %d after regeneration, want 404", rec.Code)
	}

	page, err := c.Status.GetStatusPageByProject(ctx, "self", proj.ID)
	if err != nil {
		t.Fatalf("GetStatusPageByProject: %v", err)
	}
	if page.PublicToken == oldToken {
		t.Fatal("the token did not change")
	}
	if len(page.PublicToken) != 2*domain.PublicTokenBytes {
		t.Errorf("new token is %d characters, want %d", len(page.PublicToken), 2*domain.PublicTokenBytes)
	}
	if rec := getPublic(srv, "/status/acme-"+page.PublicToken); rec.Code != http.StatusOK {
		t.Errorf("the new URL returned %d, want 200", rec.Code)
	}
}
