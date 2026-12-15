// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// leakCanary is stamped into the excluded project's name and slug and into
// every row seeded underneath it. Any surface that renders that project — by
// name, by id, or by rendering one of its errors, logs, monitors or alerts —
// puts the canary in the response body. One string to grep for instead of one
// assertion per surface.
const leakCanary = "ZZCANARYZZ"

type surfaceClass int

const (
	// mustNotLeak: a scoped member may reach it, but the response must contain
	// no trace of the project they are not scoped to.
	mustNotLeak surfaceClass = iota
	// mustDeny: org configuration, or a URL that names the excluded project.
	// A scoped member gets 404.
	mustDeny
	// exempt: carries no project data (public pages, static assets, forms).
	// Requires a written reason so "exempt" is a decision, not a shrug.
	exempt
)

type surface struct {
	// pattern is the route exactly as registered in server.go. The coverage
	// guard below matches on it, so it must stay verbatim.
	pattern string
	// url is the concrete request path. {projZ}, {groupZ}, {alertZ} and
	// {agentZ} are substituted with ids belonging to the EXCLUDED project —
	// the point is to ask for the forbidden thing by name.
	url    string
	class  surfaceClass
	reason string // required when class == exempt
}

// scopeSurfaces is the inventory every authenticated GET route must appear in.
// TestEveryGETRouteIsClassifiedForScope fails when server.go registers a route
// that is missing here, so a new surface cannot quietly skip the audit.
var scopeSurfaces = []surface{
	// --- Project-bearing surfaces: reachable, must stay canary-free ---
	{pattern: "GET /", url: "/", class: mustNotLeak},
	{pattern: "GET /errors", url: "/errors", class: mustNotLeak},
	{pattern: "GET /logs", url: "/logs", class: mustNotLeak},
	{pattern: "GET /logs/context", url: "/logs/context", class: mustNotLeak},
	{pattern: "GET /logs/history", url: "/logs/history", class: mustNotLeak},
	{pattern: "GET /logs/sparks", url: "/logs/sparks", class: mustNotLeak},
	{pattern: "GET /logs/tail", url: "/logs/tail", class: mustNotLeak},
	{pattern: "GET /logs/archive", url: "/logs/archive", class: mustNotLeak},
	{pattern: "GET /logs/archive/object", url: "/logs/archive/object", class: mustNotLeak},
	{pattern: "GET /logs/archive/context", url: "/logs/archive/context", class: mustNotLeak},
	{pattern: "GET /monitors", url: "/monitors", class: mustNotLeak},
	{pattern: "GET /endpoints", url: "/endpoints", class: mustNotLeak},
	{pattern: "GET /hosts", url: "/hosts", class: mustNotLeak},
	{pattern: "GET /alerts", url: "/alerts", class: mustNotLeak},
	{pattern: "GET /alerts/feed", url: "/alerts/feed?mode=all&since=2000-01-01T00:00:00Z", class: mustNotLeak},
	{pattern: "GET /backups", url: "/backups", class: mustNotLeak},
	{pattern: "GET /backups/report", url: "/backups/report", class: mustNotLeak},
	{pattern: "GET /projects", url: "/projects", class: mustNotLeak},
	{pattern: "GET /rotations", url: "/rotations", class: mustNotLeak},
	{pattern: "GET /rotations/{id}", url: "/rotations/rot_missing", class: mustNotLeak},

	// Child resources named directly. ChromeMiddleware only refuses when a
	// PROJECT is named, so these reach their handler with an id belonging to
	// the excluded project — exactly the shape that bypasses the seam.
	{pattern: "GET /groups/{group_key}", url: "/groups/{groupZ}", class: mustNotLeak},
	{pattern: "GET /alerts/{id}", url: "/alerts/{alertZ}", class: mustNotLeak},
	{pattern: "GET /hosts/{agent_id}/details", url: "/hosts/{agentZ}/details", class: mustNotLeak},

	// --- JSON API: same rules, different mux ---
	{pattern: "GET /api/v1/auth/me", url: "/api/v1/auth/me", class: mustNotLeak},
	{pattern: "GET /api/v1/projects", url: "/api/v1/projects", class: mustNotLeak},
	{pattern: "GET /api/v1/alerts", url: "/api/v1/alerts", class: mustNotLeak},
	{pattern: "GET /api/v1/monitors", url: "/api/v1/monitors", class: mustNotLeak},
	{pattern: "GET /api/v1/groups", url: "/api/v1/groups", class: mustNotLeak},
	{pattern: "GET /api/v1/groups/{group_key}/events", url: "/api/v1/groups/{groupZ}/events", class: mustNotLeak},
	{pattern: "GET /api/v1/logs", url: "/api/v1/logs", class: mustNotLeak},
	{pattern: "GET /api/v1/logs/context", url: "/api/v1/logs/context", class: mustNotLeak},
	{pattern: "GET /api/v1/logs/archive", url: "/api/v1/logs/archive", class: mustNotLeak},

	// --- URLs naming the excluded project: refused outright ---
	{pattern: "GET /projects/{id}", url: "/projects/{projZ}", class: mustDeny},
	{pattern: "GET /projects/{id}/warroom", url: "/projects/{projZ}/warroom", class: mustDeny},
	{pattern: "GET /projects/{id}/digest", url: "/projects/{projZ}/digest", class: mustDeny},
	{pattern: "GET /projects/{id}/first-event", url: "/projects/{projZ}/first-event", class: mustDeny},
	{pattern: "GET /projects/{id}/status", url: "/projects/{projZ}/status", class: mustDeny},
	{pattern: "GET /api/v1/projects/{id}", url: "/api/v1/projects/{projZ}", class: mustDeny},
	{pattern: "GET /api/v1/projects/{id}/routing-keys", url: "/api/v1/projects/{projZ}/routing-keys", class: mustDeny},
	{pattern: "GET /api/v1/projects/{id}/public-keys", url: "/api/v1/projects/{projZ}/public-keys", class: mustDeny},
	{pattern: "GET /api/v1/projects/{id}/backup-schedules", url: "/api/v1/projects/{projZ}/backup-schedules", class: mustDeny},
	// A monitor id names its project just as surely as a project id does: the
	// SLA of a monitor in the excluded project is that project's data.
	{pattern: "GET /api/v1/monitors/{id}/sla", url: "/api/v1/monitors/{monZ}/sla", class: mustDeny},

	// --- Org configuration: not a scoped member's business ---
	{pattern: "GET /channels", url: "/channels", class: mustDeny},
	{pattern: "GET /channels/new", url: "/channels/new", class: mustDeny},
	{pattern: "GET /policies", url: "/policies", class: mustDeny},
	{pattern: "GET /policies/new", url: "/policies/new", class: mustDeny},
	{pattern: "GET /policies/{id}/edit", url: "/policies/ep_missing/edit", class: mustDeny},
	{pattern: "GET /members", url: "/members", class: mustDeny},
	{pattern: "GET /usage", url: "/usage", class: mustDeny},
	// Retention decides when customer data is destroyed — owner/admin only,
	// like /usage, so a responder (scoped or not) never reaches it.
	{pattern: "GET /settings/retention", url: "/settings/retention", class: mustDeny},
	// API keys mint owner/admin-equivalent credentials — same class as retention.
	{pattern: "GET /settings/apikeys", url: "/settings/apikeys", class: mustDeny},
	// Same /settings/ prefix rule as retention above: owner/admin only.
	{pattern: "GET /settings/archive", url: "/settings/archive", class: mustDeny},
	{pattern: "GET /settings/archive/preset", url: "/settings/archive/preset", class: mustDeny},
	// Same /settings/ prefix rule: owner only, carries no project data either
	// way, but a scoped member has no business here.
	{pattern: "GET /settings/about", url: "/settings/about", class: mustDeny},
	{pattern: "GET /settings/instance", url: "/settings/instance", class: mustDeny},
	// Same class as /settings/about: owner-only instance provenance, no
	// project data either way, but a scoped member has no business here.
	{pattern: "GET /settings/support-bundle", url: "/settings/support-bundle", class: mustDeny},
	{pattern: "GET /api/v1/members", url: "/api/v1/members", class: mustDeny},
	{pattern: "GET /api/v1/policies", url: "/api/v1/policies", class: mustDeny},
	{pattern: "GET /api/v1/policies/{id}", url: "/api/v1/policies/ep_missing", class: mustDeny},
	{pattern: "GET /api/v1/rotations", url: "/api/v1/rotations", class: mustDeny},
	{pattern: "GET /api/v1/channels", url: "/api/v1/channels", class: mustDeny},
	{pattern: "GET /api/v1/apikeys", url: "/api/v1/apikeys", class: mustDeny},
	// Agent keys are personal (D8): a scoped member lists their own, and the
	// list must name only projects they can see.
	{pattern: "GET /api/v1/agent-keys", url: "/api/v1/agent-keys", class: mustNotLeak},
	{pattern: "GET /settings/agents", url: "/settings/agents", class: mustNotLeak},
	{pattern: "GET /settings/agents/new", url: "/settings/agents/new", class: mustNotLeak},
	// The org-wide agent audit log is owner/admin only: a responder gets 404.
	{pattern: "GET /settings/agents/activity", url: "/settings/agents/activity", class: mustDeny},
	// A key or a call the member does not own is a 404, like a missing one.
	{pattern: "GET /settings/agents/{id}/activity", url: "/settings/agents/agk_missing/activity", class: mustDeny},
	{pattern: "GET /settings/agents/{id}/activity/{call_id}", url: "/settings/agents/agk_missing/activity/aud_missing", class: mustDeny},

	// --- Exempt ---
	{pattern: "GET /favicon.ico", class: exempt, reason: "204, no body"},
	{pattern: "GET /robots.txt", class: exempt, reason: "constant disallow-all, reads no tenant data"},
	{pattern: "GET /static/", class: exempt, reason: "embedded assets, no org data"},
	{pattern: "GET /login", class: exempt, reason: "unauthenticated"},
	{pattern: "GET /healthz", class: exempt, reason: "liveness probe; returns a constant and reads no tenant data"},
	{pattern: "GET /login/magic/{token}", class: exempt, reason: "unauthenticated; the token IS the auth"},
	{pattern: "GET /invite/accept", class: exempt, reason: "unauthenticated; invitee has no account yet"},
	{pattern: "GET /ping/{token}", class: exempt, reason: "public cron ingest, token in the path"},
	{pattern: "GET /v1/ping/{name}", class: exempt, reason: "public cron ingest by monitor name, bearer/basic ingest token"},
	{pattern: "GET /dl/install-agent.sh", class: exempt, reason: "public agent installer; identical for every org, carries no data"},
	{pattern: "GET /dl/install-agent.sh.sha256", class: exempt, reason: "checksum of the above"},
	{pattern: "GET /dl/install-cli.sh", class: exempt, reason: "public CLI installer; identical for every org, carries no data"},
	{pattern: "GET /dl/install-cli.sh.sha256", class: exempt, reason: "checksum of the above"},
	{pattern: "GET /dl/{name}", class: exempt, reason: "public agent and CLI binaries; an allow-list of six filenames, no org data"},
	{pattern: "GET /schema/kissops.json", class: exempt, reason: "public JSON Schema of kissops.yaml; embedded, identical for every org, carries no data"},
	{pattern: "GET /status/{key}", class: exempt, reason: "public status page, reachable only with its capability token"},
	{pattern: "GET /status/{key}/index.json", class: exempt, reason: "public status page, reachable only with its capability token"},
	{pattern: "GET /status/{key}/feed.atom", class: exempt, reason: "public status page, reachable only with its capability token"},
	{pattern: "GET /voice/calls/{org_id}/{alert_id}", class: exempt, reason: "public HMAC-signed voice callback"},
	{pattern: "GET /projects/new", class: exempt, reason: "empty form, renders no existing project"},
	{pattern: "GET /orgs/new", class: exempt, reason: "empty form, renders no project data; SaaS-only, 404 on self-hosted"},
	{pattern: "GET /debug/requests", class: exempt, reason: "owner/admin only and off unless KISSOPS_DEBUG_BAR=1"},
	{pattern: "GET /debug/requests/{id}", class: exempt, reason: "owner/admin only and off unless KISSOPS_DEBUG_BAR=1"},
	{pattern: "GET /debug/last", class: exempt, reason: "owner/admin only and off unless KISSOPS_DEBUG_BAR=1"},
}

// scopeFixture builds a real server with two projects: one the member is
// scoped to, and one — carrying the canary in its name, slug and every child
// row — that they must never see.
type scopeFixture struct {
	c         *Container
	srv       *http.Server
	adminSess string
	scopeSess string
	repl      *strings.Replacer
}

func newScopeFixture(t *testing.T) *scopeFixture {
	t.Helper()
	ctx := context.Background()
	c, err := Build(ctx, Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	t.Cleanup(func() { c.Close() })

	srv, err := NewHTTPServer(ctx, c)
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}

	now := time.Now().UTC()
	const orgID = domain.OrgID("self")
	const projZ = domain.ProjectID("p_zzz")

	if err := c.Meta.CreateProject(ctx, &domain.Project{
		ID: "p_mine", OrgID: orgID, Slug: "mine", Name: "My Client", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateProject mine: %v", err)
	}
	if err := c.Meta.CreateProject(ctx, &domain.Project{
		ID: projZ, OrgID: orgID, Slug: strings.ToLower(leakCanary), Name: leakCanary + " Client", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateProject excluded: %v", err)
	}

	// Seed the excluded project with one row of every kind a surface renders,
	// each carrying the canary. Without this the probe would only catch a
	// leaked project NAME, and a page that renders another project's error
	// titles or log lines would pass.
	groupZ := seedExcludedProjectData(t, c, orgID, projZ, now)
	seedExcludedHost(t, c, orgID, projZ, leakCanary, now)

	// Two principals: the admin proves each surface actually renders the
	// excluded project (otherwise "no canary" passes on a blank page), and the
	// scoped member is the one under test.
	if err := c.Meta.CreateUser(ctx, &domain.User{ID: "u_scoped", Email: "scoped@example.com", CreatedAt: now}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := c.Meta.AddMembership(ctx, &domain.Membership{
		OrgID: orgID, UserID: "u_scoped", Role: domain.RoleResponder, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("test-pass-12345"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := c.Meta.UpdateUserPasswordHash(ctx, "u_scoped", hash); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if err := c.Meta.SetMemberProjectScope(ctx, orgID, "u_scoped", []domain.ProjectID{"p_mine"}); err != nil {
		t.Fatalf("SetMemberProjectScope: %v", err)
	}

	return &scopeFixture{
		c:         c,
		srv:       srv,
		adminSess: loginFor(t, srv, "admin@example.com", "test-pass-12345"),
		scopeSess: loginFor(t, srv, "scoped@example.com", "test-pass-12345"),
		repl: strings.NewReplacer(
			"{projZ}", string(projZ),
			"{groupZ}", groupZ,
			"{alertZ}", "al_"+leakCanary,
			"{agentZ}", "agent-"+leakCanary,
			"{monZ}", "pm_"+leakCanary,
		),
	}
}

func seedExcludedProjectData(t *testing.T, c *Container, orgID domain.OrgID, projZ domain.ProjectID, now time.Time) string {
	t.Helper()
	// Bound to the org being seeded, not a bare context. Every row below is
	// tenant data, so on Postgres an unbound context writes nothing — silently
	// with row-level security alone, and with a hard error under
	// KISSOPS_RLS_STRICT, which is how this was noticed.
	ctx := tenant.With(context.Background(), orgID)

	ev := &domain.ErrorEvent{
		ID: "ee_1", OrgID: orgID, ProjectID: projZ, Timestamp: now,
		Level: "error", Message: leakCanary + ": secret failure", ExcType: leakCanary + "Error",
		StackTrace: []domain.StackFrame{{Filename: leakCanary + ".py", Function: "boom", Lineno: 1}},
	}
	ev.GroupKey = c.Hash.HashError(ev)
	if err := c.Events.IngestError(ctx, ev); err != nil {
		t.Fatalf("seed error: %v", err)
	}
	if err := c.Events.IngestLogs(ctx, []domain.LogEvent{{
		OrgID: orgID, ProjectID: projZ, Category: "app", Timestamp: now,
		Raw: []byte(leakCanary + " log line"),
	}}); err != nil {
		t.Fatalf("seed logs: %v", err)
	}
	if err := c.Meta.UpsertPingMonitor(ctx, &domain.PingMonitor{
		ID: "pm_" + leakCanary, OrgID: orgID, ProjectID: projZ,
		Kind: "uptime", Name: leakCanary + " monitor", URL: "https://" + strings.ToLower(leakCanary) + ".example",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed monitor: %v", err)
	}
	if _, err := c.Meta.OpenAlert(ctx, &domain.Alert{
		ID: domain.AlertID("al_" + leakCanary), OrgID: orgID, ProjectID: projZ,
		Source: domain.AlertSourceTrigger, Severity: domain.SeverityError,
		Title: leakCanary + " is on fire", DedupKey: leakCanary,
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_default",
	}); err != nil {
		t.Fatalf("seed alert: %v", err)
	}
	return ev.GroupKey
}

// seedExcludedHost registers a host in the excluded project whose agent id is
// "agent-"+canary — what {agentZ} expands to — and whose hostname carries the
// canary, so a host surface that renders it is caught.
func seedExcludedHost(t *testing.T, c *Container, orgID domain.OrgID, projZ domain.ProjectID, canary string, now time.Time) {
	t.Helper()
	ctx := tenant.With(context.Background(), orgID)
	if _, err := c.Meta.UpsertHostSeen(ctx, orgID, projZ, "agent-"+canary, canary+"-box", now); err != nil {
		t.Fatalf("seed host: %v", err)
	}
}

// post sends a form POST the way the host modal's buttons do.
func (f *scopeFixture) post(t *testing.T, sess, url string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, f.repl.Replace(url), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	return rec.Code
}

// TestScopedMemberCannotForgetHiddenHost: Forget names a host, not a project,
// so ChromeMiddleware has nothing to refuse on. The handler must, and must
// leave the row in place. The admin control proves the URL does reach a real
// host: without it a 404 for everybody would pass.
func TestScopedMemberCannotForgetHiddenHost(t *testing.T) {
	f := newScopeFixture(t)
	ctx := tenant.With(context.Background(), "self")

	if code := f.post(t, f.scopeSess, "/hosts/{agentZ}/forget"); code != http.StatusNotFound {
		t.Fatalf("scoped responder forget: status %d, want 404", code)
	}
	if _, err := f.c.Meta.GetHost(ctx, "self", "p_zzz", "agent-"+leakCanary); err != nil {
		t.Fatalf("host gone after a refused forget: %v", err)
	}

	if code := f.post(t, f.adminSess, "/hosts/{agentZ}/forget"); code != http.StatusSeeOther {
		t.Fatalf("admin forget: status %d, want 303", code)
	}
	if _, err := f.c.Meta.GetHost(ctx, "self", "p_zzz", "agent-"+leakCanary); err == nil {
		t.Fatal("admin forget left the host in place")
	}
}

func (f *scopeFixture) get(t *testing.T, sess, url string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, f.repl.Replace(url), nil)
	req.AddCookie(&http.Cookie{Name: "sess", Value: sess})
	rec := httptest.NewRecorder()
	f.srv.Handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestScopedMemberSeesNoOtherProject is the automated form of the manual probe
// that found three leaks the unit tests had missed. It drives the handler
// NewHTTPServer actually builds, so it covers the WIRING — which is where all
// three bugs lived — rather than a middleware called in isolation.
func TestScopedMemberSeesNoOtherProject(t *testing.T) {
	f := newScopeFixture(t)

	for _, s := range scopeSurfaces {
		if s.class == exempt {
			continue
		}
		t.Run(s.pattern, func(t *testing.T) {
			code, body := f.get(t, f.scopeSess, s.url)

			switch s.class {
			case mustDeny:
				if code != http.StatusNotFound {
					t.Fatalf("status = %d, want 404 (body: %s)", code, truncate(body))
				}
			case mustNotLeak:
				// Any status is acceptable here — some of these legitimately
				// 404 on a missing child id. What matters is the body.
				if strings.Contains(body, leakCanary) {
					t.Fatalf("leaked the excluded project (status %d): %s", code, canaryContext(body))
				}
			}
			// A denial must not leak either: 404 bodies are still bodies.
			if strings.Contains(body, leakCanary) {
				t.Fatalf("denial response leaked the excluded project: %s", canaryContext(body))
			}
		})
	}
}

// TestUnscopedAdminStillSeesEverything is the control. Without it the leak
// probe above would pass on a build where every page renders nothing at all —
// "no canary" is only meaningful if the canary is reachable in the first
// place.
func TestUnscopedAdminStillSeesEverything(t *testing.T) {
	f := newScopeFixture(t)

	// One surface per data kind seeded above.
	for _, url := range []string{"/", "/projects", "/api/v1/projects", "/errors?project=p_zzz", "/alerts?scope=global", "/alerts/feed?mode=all&since=2000-01-01T00:00:00Z"} {
		code, body := f.get(t, f.adminSess, url)
		if code != http.StatusOK {
			t.Errorf("admin GET %s: status = %d, want 200", url, code)
			continue
		}
		if !strings.Contains(body, leakCanary) {
			t.Errorf("admin GET %s does not render the excluded project at all — "+
				"the leak probe would pass vacuously for this surface", url)
		}
	}
}

var routeRe = regexp.MustCompile(`(?:reg|api|(?:mux|protected)\.Handle(?:Func)?)\("(GET [^"]+)"`)

// TestEveryGETRouteIsClassifiedForScope is what makes the audit systemic
// rather than a snapshot. It reads server.go, extracts every registered GET
// route, and fails when one is missing from scopeSurfaces — so adding a new
// page without deciding whether a project-scoped member may see it breaks the
// build instead of silently shipping.
func TestEveryGETRouteIsClassifiedForScope(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	matches := routeRe.FindAllStringSubmatch(string(src), -1)
	if len(matches) < 40 {
		t.Fatalf("only %d GET routes found in server.go — the regex has drifted "+
			"from how routes are registered, and this guard is no longer guarding", len(matches))
	}

	classified := make(map[string]bool, len(scopeSurfaces))
	for _, s := range scopeSurfaces {
		if s.class == exempt && s.reason == "" {
			t.Errorf("%s is exempt without a reason", s.pattern)
		}
		if classified[s.pattern] {
			t.Errorf("%s is listed twice in scopeSurfaces", s.pattern)
		}
		classified[s.pattern] = true
	}

	var missing []string
	registered := map[string]bool{}
	for _, m := range matches {
		registered[m[1]] = true
		if !classified[m[1]] {
			missing = append(missing, m[1])
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("these GET routes are registered but not classified in scopeSurfaces:\n  %s\n\n"+
			"Decide for each whether a project-scoped member may see it, then add it as\n"+
			"mustNotLeak, mustDeny, or exempt (with a reason).", strings.Join(missing, "\n  "))
	}

	var stale []string
	for _, s := range scopeSurfaces {
		if !registered[s.pattern] {
			stale = append(stale, s.pattern)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("these entries name routes server.go no longer registers:\n  %s", strings.Join(stale, "\n  "))
	}
}

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// canaryContext returns the text around the first canary hit so a failure
// names which field leaked, not just that something did.
func canaryContext(body string) string {
	i := strings.Index(body, leakCanary)
	start := max(0, i-120)
	end := min(len(body), i+120)
	return fmt.Sprintf("…%s…", body[start:end])
}
