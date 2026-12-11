// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// TestJourneyAgentAuditSurvivesInvalidUTF8 pins I1: a header carrying an
// invalid byte, or a client name whose 200-byte clip lands inside a multibyte
// rune, still leaves exactly one audit row per call. Postgres TEXT refused
// both before, so an agent could keep its own calls out of the audit log.
func TestJourneyAgentAuditSurvivesInvalidUTF8(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		key := a.MintAgentKey(s.OrgID, s.AdminID, "utf8", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalErrors))

		badTool := httptest.NewRequest(http.MethodGet, "/api/v1/agent/whoami", nil)
		badTool.Header.Set("X-KissOPS-Tool", "kissops_whoami\xff")
		a.Bearer(key.Token).Do(badTool).MustOK()
		if n := len(agentAuditRows(t, a, s.OrgID, key.ID)); n != 1 {
			t.Fatalf("after a tool header with \\xff: %d audit rows, want 1", n)
		}

		longClient := httptest.NewRequest(http.MethodGet, "/api/v1/agent/whoami", nil)
		longClient.Header.Set("X-KissOPS-Client", strings.Repeat("a", 199)+"é")
		a.Bearer(key.Token).Do(longClient).MustOK()
		rows, err := a.C.Meta.ListAgentAudit(a.OrgCtx(s.OrgID), s.OrgID, key.ID, 10)
		if err != nil {
			t.Fatalf("ListAgentAudit: %v", err)
		}
		if len(rows) != 2 {
			t.Fatalf("after a 199×a+é client: %d audit rows, want 2", len(rows))
		}
		tools, clients := map[string]bool{}, map[string]bool{}
		for _, r := range rows {
			tools[r.Tool], clients[r.Client] = true, true
		}
		if !tools["kissops_whoami"] || !clients[strings.Repeat("a", 199)] {
			t.Errorf("stored tools %v, clients %v; want the invalid byte dropped and the client clipped on a rune boundary", tools, clients)
		}
	})
}

// TestJourneyAgentErrorsDoNotEchoInput pins I2: an error body is stored
// unfiltered in agent_audit.output_gz, so no error may quote what the agent
// sent. A bad since and an unknown log category get fixed messages.
func TestJourneyAgentErrorsDoNotEchoInput(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		key := a.MintAgentKey(s.OrgID, s.AdminID, "echo", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalErrors, domain.SignalLogsApp))

		a.Bearer(key.Token).Get("/api/v1/agent/groups?since="+url.QueryEscape(agentEmail+" Bearer "+agentBearerSecret)).
			MustStatus(http.StatusBadRequest).Contains(`"error":"bad_request"`).NotContains(agentEmail, agentBearerSecret)
		a.Bearer(key.Token).Get("/api/v1/agent/logs?category=" + url.QueryEscape(agentEmail)).
			MustStatus(http.StatusBadRequest).Contains(`"error":"unknown_category"`).NotContains(agentEmail)

		rows := agentAuditRows(t, a, s.OrgID, key.ID)
		if len(rows) != 2 {
			t.Fatalf("%d audit rows, want 2", len(rows))
		}
		for _, r := range rows {
			if r.status != http.StatusBadRequest {
				t.Errorf("audit status %d, want 400", r.status)
			}
			if bytes.Contains(r.output, []byte(agentEmail)) || bytes.Contains(r.output, []byte(agentBearerSecret)) {
				t.Errorf("audit output quotes the agent's input: %s", r.output)
			}
			if strings.Contains(r.input, agentEmail) || strings.Contains(r.input, agentBearerSecret) {
				t.Errorf("audit input kept an email or a credential: %s", r.input)
			}
		}
	})
}

// agentExpect calls path and reports, without stopping the test, a panic, a
// status other than want, or a body missing contains. The journey client
// calls the handler in process, with no net/http recovery in between, so a
// panic would otherwise take the test binary down.
func agentExpect(t *testing.T, a *apptest.App, token, path string, want int, contains string) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("GET %s panicked: %v", path, r)
		}
	}()
	resp := a.Bearer(token).Get(path)
	if resp.Code != want || !strings.Contains(resp.Body, contains) {
		t.Errorf("GET %s: %d %.200s; want %d with %q", path, resp.Code, resp.Body, want, contains)
	}
}

// TestJourneyAgentBlankProjectIsRefused pins I3: a project parameter that is
// present but blank is a 400 on every route that takes one. It used to count
// as "no project": logs/context then indexed an empty list (a panic) or
// silently picked the first project and audited none.
func TestJourneyAgentBlankProjectIsRefused(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		ts := url.QueryEscape(time.Now().UTC().Format(time.RFC3339))
		signals := []string{domain.SignalErrors, domain.SignalAlerts, domain.SignalMonitors, domain.SignalHosts, domain.SignalLogsApp}
		both := a.MintAgentKey(s.OrgID, s.AdminID, "AB", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID, projB}, signals...))

		for _, path := range []string{
			"/api/v1/agent/whoami?project=%20",
			"/api/v1/agent/status?project=%20",
			"/api/v1/agent/alerts?project=%20",
			"/api/v1/agent/alerts/al_nope?project=%20",
			"/api/v1/agent/groups?project=",
			"/api/v1/agent/groups/gk_nope?project=%20",
			"/api/v1/agent/logs?project=%20",
			"/api/v1/agent/monitors?project=%09",
			"/api/v1/agent/hosts?project=%20",
		} {
			agentExpect(t, a, both.Token, path, http.StatusBadRequest, `"error":"invalid_project"`)
		}
		agentExpect(t, a, both.Token, "/api/v1/agent/logs/context?project=%20&category=app&source=x&ts="+ts, http.StatusBadRequest, `"error":`)
		agentExpect(t, a, both.Token, "/api/v1/agent/logs/context?project="+s.ProjectSlug+"&category=%20&source=x&ts="+ts, http.StatusBadRequest, `"error":`)
		for _, r := range mustAgentAudit(t, a, s.OrgID, both.ID) {
			if r.Status != http.StatusBadRequest || r.ProjectID != "" {
				t.Errorf("audit row %s status %d project %q, want 400 and no project", r.Route, r.Status, r.ProjectID)
			}
		}

		// The creator loses sight of the key's only project: the effective
		// scope is empty. Nothing panics; a single-project read is a 404.
		responder := a.CreateUser("guard-resp@example.com", "responder-pass-123", domain.RoleResponder)
		onlyB := a.MintAgentKey(s.OrgID, responder, "onlyB", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{projB}, signals...))
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, responder, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		agentExpect(t, a, onlyB.Token, "/api/v1/agent/logs/context?project=%20&category=app&source=x&ts="+ts, http.StatusBadRequest, `"error":`)
		for _, path := range []string{
			"/api/v1/agent/logs/context?project=agent-b&category=app&source=x&ts=" + ts,
			"/api/v1/agent/logs/context?project=" + s.ProjectSlug + "&category=app&source=x&ts=" + ts,
			"/api/v1/agent/groups/gk_nope",
			"/api/v1/agent/alerts/al_nope",
		} {
			agentExpect(t, a, onlyB.Token, path, http.StatusNotFound, `"error":"not_found"`)
		}
		agentExpect(t, a, onlyB.Token, "/api/v1/agent/status", http.StatusOK, `"generated_at"`)
	})
}

// mustAgentAudit lists a key's audit rows, newest first.
func mustAgentAudit(t *testing.T, a *apptest.App, org domain.OrgID, id domain.AgentKeyID) []domain.AgentAuditRow {
	t.Helper()
	rows, err := a.C.Meta.ListAgentAudit(a.OrgCtx(org), org, id, 200)
	if err != nil {
		t.Fatalf("ListAgentAudit: %v", err)
	}
	return rows
}

// TestJourneyAgentAuditProjectIsTheObjectsProject pins I4: a single-object
// read resolves the key's scope first, answers 404 when ?project names a
// different project than the object's, and audits the project of the object
// it actually returned. ?project used to overwrite the alert's project in the
// audit row while the alert itself was still returned.
func TestJourneyAgentAuditProjectIsTheObjectsProject(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		a.Ingest().Store(s.DSNToken, agentEvent("abababababababababababababababab")).MustStatus(http.StatusAccepted)
		ctx, now := a.OrgCtx(s.OrgID), time.Now().UTC()
		if _, err := a.C.Meta.OpenAlert(ctx, &domain.Alert{ID: "al_guard_a", OrgID: s.OrgID, ProjectID: s.ProjectID, Source: domain.AlertSourceTrigger,
			Severity: domain.SeverityCritical, Title: "guard a", DedupKey: "guard-a", OpenedAt: now, LastFiredAt: now, PolicyID: s.PolicyID}); err != nil {
			t.Fatalf("OpenAlert: %v", err)
		}
		grant := agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID, projB}, domain.SignalAlerts, domain.SignalErrors)
		groupKey := agentOnlyGroupKey(t, a, a.MintAgentKey(s.OrgID, s.AdminID, "lookup", grant).Token)

		cases := []struct {
			name, path string
			status     int
		}{
			{"alert, other project", "/api/v1/agent/alerts/al_guard_a?project=agent-b", http.StatusNotFound},
			{"alert, other project by id", "/api/v1/agent/alerts/al_guard_a?project=" + string(projB), http.StatusNotFound},
			{"alert, no project", "/api/v1/agent/alerts/al_guard_a", http.StatusOK},
			{"alert, its project", "/api/v1/agent/alerts/al_guard_a?project=" + s.ProjectSlug, http.StatusOK},
			{"group, other project", "/api/v1/agent/groups/" + groupKey + "?project=agent-b", http.StatusNotFound},
			{"group, no project", "/api/v1/agent/groups/" + groupKey, http.StatusOK},
		}
		for _, c := range cases {
			key := a.MintAgentKey(s.OrgID, s.AdminID, c.name, grant)
			if resp := a.Bearer(key.Token).Get(c.path); resp.Code != c.status {
				t.Errorf("%s: status %d, want %d", c.name, resp.Code, c.status)
			}
			rows := mustAgentAudit(t, a, s.OrgID, key.ID)
			if len(rows) != 1 || rows[0].Status != c.status {
				t.Errorf("%s: %d audit rows, want one with status %d", c.name, len(rows), c.status)
				continue
			}
			if c.status == http.StatusOK && rows[0].ProjectID != s.ProjectID {
				t.Errorf("%s: audit project %q, want the object's project %q", c.name, rows[0].ProjectID, s.ProjectID)
			}
			if c.status == http.StatusNotFound && rows[0].ProjectID == s.ProjectID {
				t.Errorf("%s: a 404 audits the hidden object's project %q", c.name, rows[0].ProjectID)
			}
			// The path value is part of the recorded input.
			wantPath := `"path":{"id":"al_guard_a"}`
			if strings.HasPrefix(c.name, "group") {
				wantPath = `"path":{"group_key":"` + groupKey + `"}`
			}
			if !strings.Contains(rows[0].InputJSON, wantPath) {
				t.Errorf("%s: audit input %s, want %s", c.name, rows[0].InputJSON, wantPath)
			}
		}
	})
}

// TestJourneyAgentStatusCountsAlertsInScope pins I5: status counts the open
// and acked alerts of the projects in scope. It used to read the org's 200
// most recent open alerts and filter them afterwards, so a busy project
// outside the key's scope hid the in-scope ones.
func TestJourneyAgentStatusCountsAlertsInScope(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		ctx, now := a.OrgCtx(s.OrgID), time.Now().UTC()
		open := func(id string, pid domain.ProjectID, at time.Time) {
			t.Helper()
			if _, err := a.C.Meta.OpenAlert(ctx, &domain.Alert{ID: domain.AlertID(id), OrgID: s.OrgID, ProjectID: pid, Source: domain.AlertSourceTrigger,
				Severity: domain.SeverityCritical, Title: "status " + id, DedupKey: id, OpenedAt: at, LastFiredAt: at, PolicyID: s.PolicyID}); err != nil {
				t.Fatalf("OpenAlert %s: %v", id, err)
			}
		}
		open("al_status_a", s.ProjectID, now.Add(-time.Hour))
		for i := 0; i < 205; i++ {
			open(fmt.Sprintf("al_status_b_%03d", i), projB, now)
		}
		key := a.MintAgentKey(s.OrgID, s.AdminID, "A", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalAlerts))

		type statusAlerts struct {
			Alerts struct {
				Open int `json:"open"`
				Top  []struct {
					ID     string `json:"id"`
					Status string `json:"status"`
				} `json:"top"`
			} `json:"alerts"`
		}
		var st statusAlerts
		a.Bearer(key.Token).Get("/api/v1/agent/status").MustOK().JSON(&st)
		if st.Alerts.Open != 1 || len(st.Alerts.Top) != 1 || st.Alerts.Top[0].ID != "al_status_a" {
			t.Fatalf("status alerts with 205 open elsewhere = %+v, want open=1 with al_status_a on top", st.Alerts)
		}

		// Acked still needs attention and counts; resolved does not.
		open("al_status_acked", s.ProjectID, now.Add(-2*time.Hour))
		if err := a.C.Meta.AckAlert(ctx, s.OrgID, "al_status_acked", s.AdminID, now); err != nil {
			t.Fatalf("AckAlert: %v", err)
		}
		open("al_status_resolved", s.ProjectID, now)
		if err := a.C.Meta.ResolveAlert(ctx, s.OrgID, "al_status_resolved", nil, now, "test"); err != nil {
			t.Fatalf("ResolveAlert: %v", err)
		}
		st = statusAlerts{}
		a.Bearer(key.Token).Get("/api/v1/agent/status").MustOK().JSON(&st)
		if st.Alerts.Open != 2 || len(st.Alerts.Top) != 2 || st.Alerts.Top[0].ID != "al_status_a" || st.Alerts.Top[1].ID != "al_status_acked" {
			t.Errorf("status alerts with one acked and one resolved added = %+v, want open=2: al_status_a then al_status_acked", st.Alerts)
		}
	})
}
