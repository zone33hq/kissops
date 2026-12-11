// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// scopeCanaryName is stamped into the excluded project's name, its error, its
// log line and its alert — one string to grep for, mirroring
// internal/app/scope_leak_test.go's leakCanary.
const scopeCanaryName = "SCOPECANARYZZZ"

// TestJourneyScopedMemberCannotSeeOtherProject is scope_leak_test.go's intent
// driven through the apptest fixture instead of a bespoke server: create a
// second project the member is not scoped to, seed it with data carrying the
// canary, and prove a project-scoped responder never sees it on the three
// list surfaces the brief calls out, while the admin control does.
func TestJourneyScopedMemberCannotSeeOtherProject(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			projB := scopeCanarySeedProject(t, a, s)

			const email, pass = "scoped-journey@example.com", "scoped-pass-12345"
			uid := a.CreateUser(email, pass, domain.RoleResponder)
			if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, uid, []domain.ProjectID{s.ProjectID}); err != nil {
				t.Fatalf("SetMemberProjectScope: %v", err)
			}
			sess := a.Login(email, pass)

			// Naming the excluded project outright is refused before its
			// handler ever runs (ChromeMiddleware) — 404, not 403, so a scoped
			// member cannot even probe for the project's existence. Pinned to
			// 404 per internal/app/scope_leak_test.go's mustDeny class for this
			// exact route.
			sess.Get("/projects/" + string(projB)).MustStatus(http.StatusNotFound)

			sess.Get("/errors").MustOK().NotContains(scopeCanaryName)
			sess.Get("/alerts").MustOK().NotContains(scopeCanaryName)

			// Plain "/logs" (no ?project=) is not a real test of scoping here:
			// LogsHandler.Page's no-?project fallback always picks projects[0]
			// — the org's first-created project, i.e. the seed project — so it
			// would pass even with scope enforcement disabled outright. Naming
			// project B explicitly is what actually exercises the boundary:
			// ChromeMiddleware refuses a project outside the caller's scope
			// before LogsHandler.Page ever runs (chrome.go: "current != "" &&
			// !containsProject(...)" => 404), the same refusal /projects/{id}
			// hit above.
			sess.Get("/logs?project=" + string(projB)).MustStatus(http.StatusNotFound)

			// Control: the same data, unscoped, DOES show up — proving the
			// three checks above are not vacuous (a page that renders nothing
			// at all would pass "no canary" for free).
			a.Admin().Get("/errors").MustOK().Contains(scopeCanaryName)
			a.Admin().Get("/alerts").MustOK().Contains(scopeCanaryName)
			a.Admin().Get("/logs?project=" + string(projB)).MustOK().Contains(scopeCanaryName)
		})
	}
}

// scopeCanarySeedProject creates a second project — named after the canary —
// and seeds it with one error, one log line and one open alert, all carrying
// the canary, through the fixture's real HTTP ingest endpoints (and a.C.Meta
// for the project/token/alert rows the ingest endpoints don't expose).
//
// The clock is advanced first so this project's created_at strictly follows
// the seed project's: ListProjects orders by created_at
// (internal/storage/sqlstore/meta.go), and LogsHandler.Page's no-?project
// default picks projects[0] — an equal-timestamp tie would leave that pick
// unspecified and the /logs assertions flaky.
func scopeCanarySeedProject(t *testing.T, a *apptest.App, s *apptest.Seed) domain.ProjectID {
	t.Helper()
	now := a.Clock.Advance(time.Minute)
	const projB = domain.ProjectID("p_scope_canary")
	orgCtx := a.OrgCtx(s.OrgID)

	if err := a.C.Meta.CreateProject(orgCtx, &domain.Project{
		ID: projB, OrgID: s.OrgID, Slug: "scope-canary", Name: scopeCanaryName + " Client", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	tok := &domain.IngestToken{
		ID: "tok_scope_canary", OrgID: s.OrgID, ProjectID: projB,
		Token: "scopecanarytoken0123456789abcdef", CreatedAt: now,
	}
	if err := a.C.Meta.CreateIngestToken(orgCtx, tok); err != nil {
		t.Fatalf("CreateIngestToken: %v", err)
	}

	envelope := `{}
{"type":"event"}
{"exception":{"values":[{"type":"` + scopeCanaryName + `Error","value":"boom"}]}}
`
	a.Ingest().Envelope(tok.Token, []byte(envelope)).MustStatus(http.StatusAccepted)

	logsBody := `{"events":[{"level":"info","source":"scope-canary-svc","raw":"` + scopeCanaryName + ` log line"}]}`
	a.Ingest().Logs(tok.Token, "app", []byte(logsBody)).MustStatus(http.StatusAccepted)

	if _, err := a.C.Meta.OpenAlert(orgCtx, &domain.Alert{
		ID: domain.AlertID("al_scope_canary"), OrgID: s.OrgID, ProjectID: projB,
		Source: domain.AlertSourceTrigger, Severity: domain.SeverityError,
		Title: scopeCanaryName + " is on fire", DedupKey: scopeCanaryName,
		OpenedAt: now, LastFiredAt: now, PolicyID: s.PolicyID,
	}); err != nil {
		t.Fatalf("OpenAlert: %v", err)
	}
	return projB
}
