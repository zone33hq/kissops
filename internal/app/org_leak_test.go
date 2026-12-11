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

	"golang.org/x/crypto/bcrypt"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// The org boundary, probed the way scope_leak_test.go probes the project
// boundary — same canary, same route inventory, one rung further out.
//
// The difference is the actor. There, a project-scoped member is held back by
// ChromeMiddleware and per-project checks in the handlers. Here the actor is a
// full OWNER of their own org, unscoped, with every permission their org can
// grant. Nothing in the handler layer is supposed to stop them: the only thing
// between them and the other tenant's data is the tenant boundary itself —
// `org_id = ?` in the query, and the row-level security policy underneath it.
//
// So this runs on Postgres, and only on Postgres. On SQLite there is no policy
// to test and the probe would pass on the WHERE clauses alone, which is the
// weaker of the two guarantees and the one already covered elsewhere.

const orgCanary = "ZZORGCANARYZZ"

// orgFixture is two tenants that share an install and must never see each
// other. Org A is the bootstrap org; org Z carries the canary in its project
// name and in one row of every kind a surface renders.
type orgFixture struct {
	c     *Container
	srv   *http.Server
	aSess string // owner of org A — the actor under test
	zSess string // owner of org Z — the control
	projZ domain.ProjectID
	repl  *strings.Replacer
}

func newOrgFixture(t *testing.T) *orgFixture {
	t.Helper()
	c, srv := newPGApp(t, Config{})
	now := time.Now().UTC()

	const orgZ = domain.OrgID("org_zzz")
	const projZ = domain.ProjectID("p_zzz")

	// Org A is the one SelfHostedBootstrap made, with admin@example.com owning
	// it. Org Z is built here alongside it.
	sys := tenant.AsSystem(context.Background())
	if err := c.Meta.CreateOrg(sys, &domain.Org{
		ID: orgZ, Name: orgCanary + " Ltd", Plan: "self_hosted", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateOrg Z: %v", err)
	}

	// Everything below belongs to org Z, so bind the scope. Under
	// KISSOPS_RLS_STRICT this is not optional — an unscoped write is refused,
	// which is the whole point of the flag.
	ctxZ := tenant.With(context.Background(), orgZ)
	if err := c.Meta.CreateProject(ctxZ, &domain.Project{
		ID: projZ, OrgID: orgZ, Slug: strings.ToLower(orgCanary), Name: orgCanary + " Client",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateProject Z: %v", err)
	}
	groupZ := seedExcludedProjectData(t, c, orgZ, projZ, now)
	seedExcludedHost(t, c, orgZ, projZ, orgCanary, now)

	hash, err := bcrypt.GenerateFromPassword([]byte("test-pass-12345"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := c.Meta.CreateUser(sys, &domain.User{
		ID: "u_zowner", Email: "owner@zzz.example", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateUser Z: %v", err)
	}
	if err := c.Meta.AddMembership(ctxZ, &domain.Membership{
		OrgID: orgZ, UserID: "u_zowner", Role: domain.RoleOwner, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("AddMembership Z: %v", err)
	}
	if err := c.Meta.UpdateUserPasswordHash(sys, "u_zowner", hash); err != nil {
		t.Fatalf("set password Z: %v", err)
	}

	return &orgFixture{
		c:     c,
		srv:   srv,
		aSess: loginFor(t, srv, "admin@example.com", "test-pass-12345"),
		zSess: loginFor(t, srv, "owner@zzz.example", "test-pass-12345"),
		projZ: projZ,
		repl: strings.NewReplacer(
			"{projZ}", string(projZ),
			"{groupZ}", groupZ,
			"{alertZ}", "al_"+orgCanary,
			"{agentZ}", "agent-"+orgCanary,
		),
	}
}

func (f *orgFixture) get(t *testing.T, sess, url string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, f.repl.Replace(url), nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestOrgOwnerSeesNoOtherTenant is the probe.
//
// It reuses scopeSurfaces rather than declaring a second inventory, so a route
// added tomorrow is covered by both audits at once and
// TestEveryGETRouteIsClassifiedForScope keeps guarding the list for both.
//
// The classes are read differently here, and deliberately so. A surface marked
// mustDeny there is org configuration a project-scoped MEMBER may not see —
// /channels, /members, /usage. An org owner may absolutely see those; what they
// may not see is the other tenant's rows in them. So the assertion for every
// non-exempt surface collapses to the same one: whatever the status, the body
// must not contain org Z's canary.
func TestOrgOwnerSeesNoOtherTenant(t *testing.T) {
	f := newOrgFixture(t)

	for _, s := range scopeSurfaces {
		if s.class == exempt {
			continue
		}
		t.Run(s.pattern, func(t *testing.T) {
			code, body := f.get(t, f.aSess, s.url)
			if code >= 500 {
				t.Fatalf("status = %d — a server error proves nothing either way: %s",
					code, truncate(body))
			}
			if strings.Contains(body, orgCanary) {
				t.Fatalf("org A's owner saw org Z's data (status %d): %s",
					code, orgCanaryContext(body))
			}
		})
	}
}

// TestOrgOwnerCannotAddressAnotherTenantsRowsByID is the sharper half.
//
// Not rendering another tenant's rows in a list is one thing; the ids in that
// tenant are short and structured, and asking for one directly is the attack
// that actually gets tried. Each URL below names a row that exists — it belongs
// to org Z — so a handler that looks up by id alone answers it happily.
func TestOrgOwnerCannotAddressAnotherTenantsRowsByID(t *testing.T) {
	f := newOrgFixture(t)

	for _, url := range []string{
		"/projects/{projZ}",
		"/projects/{projZ}/warroom",
		"/projects/{projZ}/digest",
		"/projects/{projZ}/status",
		"/api/v1/projects/{projZ}",
		"/groups/{groupZ}",
		"/alerts/{alertZ}",
		"/api/v1/groups/{groupZ}/events",
		"/hosts/{agentZ}/details",
	} {
		t.Run(url, func(t *testing.T) {
			code, body := f.get(t, f.aSess, url)
			if code == http.StatusOK && strings.Contains(body, orgCanary) {
				t.Fatalf("org A's owner fetched org Z's row directly: %s", orgCanaryContext(body))
			}
			if strings.Contains(body, orgCanary) {
				t.Fatalf("denial response still leaked org Z's data (status %d): %s",
					code, orgCanaryContext(body))
			}
		})
	}
}

// TestOrgOwnerCannotForgetAnotherTenantsHost is the write half of the probe
// above: org A's owner names org Z's host in a Forget, and the host survives.
func TestOrgOwnerCannotForgetAnotherTenantsHost(t *testing.T) {
	f := newOrgFixture(t)
	req := httptest.NewRequest(http.MethodPost, f.repl.Replace("/hosts/{agentZ}/forget"), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "sess", Value: f.aSess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("org A owner forget of org Z host: status %d, want 404", rec.Code)
	}
	ctxZ := tenant.With(context.Background(), "org_zzz")
	if _, err := f.c.Meta.GetHost(ctxZ, "org_zzz", f.projZ, "agent-"+orgCanary); err != nil {
		t.Fatalf("org Z's host is gone after org A's refused forget: %v", err)
	}
}

// TestOrgZOwnerStillSeesItsOwnData is the control, and without it everything
// above is worthless: "no canary" passes trivially against a build where every
// page renders nothing, or where the fixture never seeded anything at all.
//
// Same requests, same canary, the other tenant's session — these must find it.
func TestOrgZOwnerStillSeesItsOwnData(t *testing.T) {
	f := newOrgFixture(t)

	for _, url := range []string{"/", "/projects", "/api/v1/projects"} {
		code, body := f.get(t, f.zSess, url)
		if code != http.StatusOK {
			t.Errorf("org Z owner GET %s: status = %d, want 200", url, code)
			continue
		}
		if !strings.Contains(body, orgCanary) {
			t.Errorf("org Z's owner cannot see org Z's own data at %s — "+
				"the leak probe passes vacuously for this surface", url)
		}
	}
}

func orgCanaryContext(body string) string {
	i := strings.Index(body, orgCanary)
	start := max(0, i-120)
	end := min(len(body), i+120)
	return "…" + body[start:end] + "…"
}
