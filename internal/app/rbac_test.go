// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// Roles, audited the way scope_leak_test.go audits projects.
//
// This is the one boundary row-level security cannot help with. A policy keys
// on org and nothing else, so every member of an org — owner, admin, responder
// — passes it identically. Whether a responder may delete a notification
// channel is a question the handler layer answers: internal/app/authz.go's
// routeRoles table is the one place that says which role a route needs, and
// its own TestEveryMutatingRouteHasARole (authz_test.go) plus the boot-time
// panic in minRoleFor catch a new mutating route joining without a role — that
// static, source-level half already lives in authz_test.go, so this file adds
// no second inventory of its own. It boots a real server, logs in for real,
// and checks the status code a responder and an owner actually get, for every
// route routeRoles gates at domain.RoleAdmin — the net-new value a source
// read can't provide.
//
// Runs on SQLite: role enforcement is engine-independent, so it belongs in the
// fast suite that gates every push rather than behind Docker.

// managerOnlyRoutes returns the mutating (non-GET) patterns routeRoles gates
// at domain.RoleAdmin, sorted for stable subtest names. Deriving from
// routeRoles — rather than a second, hand-maintained list — means this file
// and authz_test.go can never silently disagree about who may call a route:
// there is exactly one place (internal/app/authz.go) that says so.
func managerOnlyRoutes() []string {
	var out []string
	for pattern, role := range routeRoles {
		if role != domain.RoleAdmin {
			continue
		}
		if strings.HasPrefix(pattern, "GET ") || strings.HasPrefix(pattern, "HEAD ") {
			continue
		}
		out = append(out, pattern)
	}
	sort.Strings(out)
	return out
}

// concreteURL turns a registered pattern's path into a syntactically valid
// request path by replacing each {wildcard} segment with a fixed placeholder.
// The placeholder's value never matters here: TestResponderIsRefusedManagerOnlyRoutes
// and TestOwnerIsNotRefusedManagerOnlyRoutes only distinguish 403 (the role
// gate) from everything else, and a missing id 404s the same way whether the
// placeholder is realistic or not.
func concreteURL(pattern string) (method, url string) {
	method, path, _ := strings.Cut(pattern, " ")
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
			segs[i] = "x1"
		}
	}
	return method, strings.Join(segs, "/")
}

type rbacFixture struct {
	c         *Container
	srv       *http.Server
	ownerSess string
	adminSess string
	respSess  string
}

func newRBACFixture(t *testing.T) *rbacFixture { return newRBACFixtureWith(t, nil) }

// newRBACFixtureWith is newRBACFixture with a hook to adjust the config
// before Build: a SaaS deploy, an instance-admin list.
func newRBACFixtureWith(t *testing.T, mutate func(*Config)) *rbacFixture {
	t.Helper()
	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
		// DebugBar: routeRoles gates POST /debug/requests/{id}/explain at
		// domain.RoleAdmin, but the four /debug/* routes only register when
		// DebugRing is non-nil (server.go). Without this, that pattern isn't
		// registered here at all and a POST falls through to the "GET /"
		// catch-all's 405, which TestResponderIsRefusedManagerOnlyRoutes
		// correctly refuses to count as a role refusal — so the route needs
		// to actually be live for its role gate to be exercised for real.
		DebugBar: true,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	t.Cleanup(func() { c.Close() })

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	// A responder: a full member of the org, with no project scoping at all.
	// That matters — a scoped member is refused org config by a different rule
	// (chrome.go's orgConfigPrefixes), and testing with one would credit role
	// enforcement for work project-scoping is doing.
	orgCtx := tenant.With(ctx, "self")
	now := time.Now().UTC()
	if err := c.Meta.CreateUser(orgCtx, &domain.User{
		ID: "u_resp", Email: "responder@example.com", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := c.Meta.AddMembership(orgCtx, &domain.Membership{
		OrgID: "self", UserID: "u_resp", Role: domain.RoleResponder, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("test-pass-12345"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := c.Meta.UpdateUserPasswordHash(orgCtx, "u_resp", hash); err != nil {
		t.Fatalf("set password: %v", err)
	}

	// An admin: org manager, but not owner. The two ranks are identical for
	// every settings route except the owner-only ones, which is exactly the
	// distinction the nav has to be able to draw.
	if err := c.Meta.CreateUser(orgCtx, &domain.User{
		ID: "u_admin2", Email: "orgadmin@example.com", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	if err := c.Meta.AddMembership(orgCtx, &domain.Membership{
		OrgID: "self", UserID: "u_admin2", Role: domain.RoleAdmin, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("AddMembership admin: %v", err)
	}
	if err := c.Meta.UpdateUserPasswordHash(orgCtx, "u_admin2", hash); err != nil {
		t.Fatalf("set admin password: %v", err)
	}

	return &rbacFixture{
		c:         c,
		srv:       srv,
		ownerSess: loginFor(t, srv, "admin@example.com", "test-pass-12345"),
		adminSess: loginFor(t, srv, "orgadmin@example.com", "test-pass-12345"),
		respSess:  loginFor(t, srv, "responder@example.com", "test-pass-12345"),
	}
}

// getHTML fetches a page and returns its status and body, so a test can
// assert on what the nav actually rendered rather than only on a status code.
func (f *rbacFixture) getHTML(t *testing.T, sess, url string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (f *rbacFixture) do(t *testing.T, sess, pattern string) int {
	t.Helper()
	method, url := concreteURL(pattern)
	req := httptest.NewRequest(method, url, strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	return rec.Code
}

// TestResponderIsRefusedManagerOnlyRoutes is the behavioural half.
//
// A refusal is 403 or 404 — chrome.go prefers 404 so a member cannot probe for
// the existence of things they have no business knowing, and the members
// handlers return 403. Either is a refusal; what must not happen is the request
// reaching the handler and being processed.
func TestResponderIsRefusedManagerOnlyRoutes(t *testing.T) {
	f := newRBACFixture(t)

	for _, pattern := range managerOnlyRoutes() {
		t.Run(pattern, func(t *testing.T) {
			code := f.do(t, f.respSess, pattern)
			if code != http.StatusForbidden && code != http.StatusNotFound {
				t.Errorf("responder got %d, want 403 or 404 — this route administers "+
					"the organisation and a responder reached it", code)
			}
		})
	}
}

// TestOwnerIsNotRefusedManagerOnlyRoutes is the control. Without it the test
// above passes on a build where every one of these routes 404s for everybody,
// which would be a broken app rather than a secure one.
//
// Owners get past the role gate; what they then hit is ordinary handler
// behaviour for an empty form or a missing id, which is not a role refusal. So
// the assertion is narrow on purpose: a 403 means the role gate rejected an
// owner, and that is the only outcome this can rule out.
func TestOwnerIsNotRefusedManagerOnlyRoutes(t *testing.T) {
	f := newRBACFixture(t)

	for _, pattern := range managerOnlyRoutes() {
		t.Run(pattern, func(t *testing.T) {
			if code := f.do(t, f.ownerSess, pattern); code == http.StatusForbidden {
				t.Errorf("owner got 403 on a route they administer — " +
					"the role gate is refusing the wrong people")
			}
		})
	}
}

// TestSettingsInstanceIsOwnerOnly pins the Instance page's role gate
// (routeRoles["GET /settings/instance"] = domain.RoleOwner). managerOnlyRoutes()
// above doesn't cover it: that helper is scoped to domain.RoleAdmin mutating
// routes, and this is a GET gated one rank higher, at owner — so it needs its
// own pair the way the manager-only routes get theirs.
func TestSettingsInstanceIsOwnerOnly(t *testing.T) {
	f := newRBACFixture(t)

	if code := f.do(t, f.respSess, "GET /settings/instance"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("responder got %d, want 403 or 404 — a non-owner reached the build page", code)
	}
	if code := f.do(t, f.ownerSess, "GET /settings/instance"); code == http.StatusForbidden {
		t.Error("owner got 403 on the Instance page — the role gate is refusing the wrong people")
	}
}

// TestSupportBundleDownloadIsOwnerOnly pins the download route's role gate
// (routeRoles["GET /settings/support-bundle"] = domain.RoleOwner) the same
// way TestSettingsInstanceIsOwnerOnly pins the page it lives on — plus admin,
// because the tarball this route streams carries process state and schema
// detail an org admin has no standing reason to pull off the box.
func TestSupportBundleDownloadIsOwnerOnly(t *testing.T) {
	f := newRBACFixture(t)

	if code := f.do(t, f.respSess, "GET /settings/support-bundle"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("responder got %d, want 403 or 404 — a non-owner downloaded a support bundle", code)
	}
	if code := f.do(t, f.adminSess, "GET /settings/support-bundle"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("admin got %d, want 403 or 404 — a non-owner downloaded a support bundle", code)
	}
	if code := f.do(t, f.ownerSess, "GET /settings/support-bundle"); code == http.StatusForbidden {
		t.Error("owner got 403 on the support-bundle download — the role gate is refusing the wrong people")
	}
}

// TestSupportBundleSendIsOwnerOnly pins the send route's role gate
// (routeRoles["POST /settings/support-bundle/send"] = domain.RoleOwner) the
// same way TestSupportBundleDownloadIsOwnerOnly pins the download it sits
// beside.
//
// newRBACFixture never sets KISSOPS_SUPPORT_URL, so even the owner sees 404
// here — that is Send's own off-switch answering (no intake configured), a
// separate mechanism from the role gate this test exists to pin. 404 is an
// accepted "not refused for lack of role" outcome here for the same reason
// it is accepted throughout this file: requireRole runs before the handler
// body, so a responder or admin denied by role never even reaches the
// config check.
func TestSupportBundleSendIsOwnerOnly(t *testing.T) {
	f := newRBACFixture(t)

	if code := f.do(t, f.respSess, "POST /settings/support-bundle/send"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("responder got %d, want 403 or 404 — a non-owner reached the support-bundle send route", code)
	}
	if code := f.do(t, f.adminSess, "POST /settings/support-bundle/send"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("admin got %d, want 403 or 404 — a non-owner reached the support-bundle send route", code)
	}
	if code := f.do(t, f.ownerSess, "POST /settings/support-bundle/send"); code == http.StatusForbidden {
		t.Error("owner got 403 on the support-bundle send route — the role gate is refusing the wrong people")
	}
}

// TestInstanceNavEntryMatchesItsRoleGate keeps the nav and the route agreeing.
//
// About was unreachable — the page existed and nothing linked it — and the
// first fix put the link in base.html's .OrgManager block, which is
// owner-or-admin while the route is owner-only. That traded an invisible page
// for a visible link that answers 403, which is worse: it teaches an admin
// the UI is broken. .OrgOwner gates the entry now, and this pins both halves
// so the next person to widen either one has to widen the other.
func TestInstanceNavEntryMatchesItsRoleGate(t *testing.T) {
	f := newRBACFixture(t)

	const link = `href="/settings/instance"`

	code, body := f.getHTML(t, f.ownerSess, "/projects")
	if code != http.StatusOK {
		t.Fatalf("owner GET /projects = %d, want 200", code)
	}
	if !strings.Contains(body, link) {
		t.Error("the owner's nav has no Instance health entry — the page is reachable only by typing the URL again")
	}

	code, body = f.getHTML(t, f.adminSess, "/projects")
	if code != http.StatusOK {
		t.Fatalf("admin GET /projects = %d, want 200", code)
	}
	if strings.Contains(body, link) {
		t.Error("the admin's nav offers Instance health, which the route answers 403 — a link that refuses the person who clicks it")
	}

	// The nav and the gate have to say the same thing, so assert the gate
	// here too rather than trusting that they were wired from one source.
	if code := f.do(t, f.adminSess, "GET /settings/instance"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("admin GET /settings/instance = %d, want 403 or 404 — the route is owner-only", code)
	}
}

// TestSettingsAboutRedirectsToInstance keeps old bookmarks working without
// telling a non-owner where the page lives.
func TestSettingsAboutRedirectsToInstance(t *testing.T) {
	f := newRBACFixture(t)

	req := httptest.NewRequest(http.MethodGet, "/settings/about", nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: f.ownerSess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/settings/instance" {
		t.Fatalf("owner GET /settings/about = %d Location %q, want 301 /settings/instance", rec.Code, rec.Header().Get("Location"))
	}

	if code := f.do(t, f.respSess, "GET /settings/about"); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("responder GET /settings/about = %d, want 403/404 — the redirect must not answer non-owners", code)
	}
}

// TestSaaSInstanceNavMatchesItsGate is the SaaS half of the nav/route
// agreement: an unlisted SaaS owner sees no link and gets 404; a listed one
// sees the link and gets the page.
func TestSaaSInstanceNavMatchesItsGate(t *testing.T) {
	const link = `href="/settings/instance"`

	unlisted := newRBACFixtureWith(t, func(c *Config) { c.DeployMode = "saas" })
	if _, body := unlisted.getHTML(t, unlisted.ownerSess, "/projects"); strings.Contains(body, link) {
		t.Error("unlisted SaaS owner's nav offers Instance health, which answers 404")
	}
	if code := unlisted.do(t, unlisted.ownerSess, "GET /settings/instance"); code != http.StatusNotFound {
		t.Errorf("unlisted SaaS owner GET /settings/instance = %d, want 404", code)
	}

	listed := newRBACFixtureWith(t, func(c *Config) {
		c.DeployMode = "saas"
		c.InstanceAdmins = []string{"admin@example.com"}
	})
	if _, body := listed.getHTML(t, listed.ownerSess, "/projects"); !strings.Contains(body, link) {
		t.Error("listed SaaS owner's nav has no Instance health entry")
	}
	if code := listed.do(t, listed.ownerSess, "GET /settings/instance"); code != http.StatusOK {
		t.Errorf("listed SaaS owner GET /settings/instance = %d, want 200", code)
	}
}

// TestSaaSInstanceRoutesNeedAnInstanceOperator pins I10b: on SaaS an org
// owner is a customer, and the support bundle is our infrastructure's
// internals. Owner rank is necessary but not sufficient; the email must be in
// KISSOPS_INSTANCE_ADMINS. Refusal is 404 so the route's existence leaks
// nothing.
func TestSaaSInstanceRoutesNeedAnInstanceOperator(t *testing.T) {
	routes := []string{
		"GET /settings/support-bundle",
		"POST /settings/support-bundle/send",
	}

	t.Run("owner not listed", func(t *testing.T) {
		f := newRBACFixtureWith(t, func(c *Config) {
			c.DeployMode = "saas"
			c.InstanceAdmins = []string{"ops@kissops.example"}
		})
		for _, r := range routes {
			if code := f.do(t, f.ownerSess, r); code != http.StatusNotFound {
				t.Errorf("%s: unlisted SaaS owner got %d, want 404", r, code)
			}
		}
	})

	t.Run("list unset fails closed", func(t *testing.T) {
		f := newRBACFixtureWith(t, func(c *Config) { c.DeployMode = "saas" })
		for _, r := range routes {
			if code := f.do(t, f.ownerSess, r); code != http.StatusNotFound {
				t.Errorf("%s: SaaS owner with no admin list got %d, want 404", r, code)
			}
		}
	})

	t.Run("owner listed", func(t *testing.T) {
		f := newRBACFixtureWith(t, func(c *Config) {
			c.DeployMode = "saas"
			c.InstanceAdmins = []string{"admin@example.com"}
		})
		if code := f.do(t, f.ownerSess, "GET /settings/support-bundle"); code != http.StatusOK {
			t.Errorf("listed SaaS owner got %d on the bundle download, want 200", code)
		}
	})

	t.Run("listed but not owner is still refused", func(t *testing.T) {
		f := newRBACFixtureWith(t, func(c *Config) {
			c.DeployMode = "saas"
			c.InstanceAdmins = []string{"orgadmin@example.com"}
		})
		if code := f.do(t, f.adminSess, "GET /settings/support-bundle"); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("listed org admin got %d, want 403/404: the list adds a gate, it does not replace the owner role", code)
		}
	})
}

// TestRecentErrorsAndBadgeFollowTheInstanceGate pins that both the Recent
// errors section (I5) and the nav badge (I15) follow the same instance gate
// as the rest of the page on SaaS: an instance operator sees both, and a
// non-operator org admin sees neither.
func TestRecentErrorsAndBadgeFollowTheInstanceGate(t *testing.T) {
	f := newRBACFixtureWith(t, func(c *Config) {
		c.DeployMode = "saas"
		c.InstanceAdmins = []string{"admin@example.com"}
	})
	now := time.Now()
	if err := f.c.Meta.RecordInstanceEvents(context.Background(), []domain.InstanceEvent{
		{Level: "ERROR", Site: "x.go:1", Msg: "visible to operators only", At: now},
	}, now); err != nil {
		t.Fatal(err)
	}

	code, body := f.getHTML(t, f.ownerSess, "/settings/instance")
	if code != http.StatusOK || !strings.Contains(body, "visible to operators only") {
		t.Fatalf("listed owner: %d, recent error shown=%v", code, strings.Contains(body, "visible to operators only"))
	}
	_, body = f.getHTML(t, f.ownerSess, "/projects")
	if !strings.Contains(body, "data-instance-errors") && !strings.Contains(body, "new instance errors") {
		t.Error("listed owner sees no badge for an unseen error")
	}
	_, body = f.getHTML(t, f.adminSess, "/projects")
	if strings.Contains(body, "new instance errors") {
		t.Error("a non-operator sees the instance error badge")
	}
}
