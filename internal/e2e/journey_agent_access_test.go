// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

var emailTokenRe = regexp.MustCompile(`‹email:[0-9a-f]{10}›`)

func agentGrant(access domain.AgentAccess, privacy domain.AgentPrivacy, projects []domain.ProjectID, signals ...string) domain.AgentGrant {
	return domain.AgentGrant{ProjectIDs: projects, Signals: signals, Access: access, Privacy: privacy}
}

// TestJourneyAgentKeyAuthIsolation pins D5: kagt_ works only under
// /api/v1/agent/*, and nothing else works there.
func TestJourneyAgentKeyAuthIsolation(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projects := []domain.ProjectID{s.ProjectID}
		key := a.MintAgentKey(s.OrgID, s.AdminID, "journey", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors))

		var who struct {
			Name     string `json:"name"`
			Owner    string `json:"owner"`
			Access   string `json:"access"`
			Privacy  string `json:"privacy"`
			Signals  []string
			Projects []struct {
				ID string `json:"id"`
			} `json:"projects"`
		}
		a.Bearer(key.Token).Get("/api/v1/agent/whoami").MustOK().JSON(&who)
		if who.Name != "journey" || who.Access != "read" || who.Privacy != "pseudonymize" ||
			len(who.Projects) != 1 || who.Projects[0].ID != string(s.ProjectID) {
			t.Fatalf("whoami = %+v", who)
		}
		if !emailTokenRe.MatchString(who.Owner) {
			t.Errorf("whoami owner = %q, want a pseudonym for a pseudonymized key", who.Owner)
		}

		// kagt_ is refused everywhere outside the agent API.
		a.Bearer(key.Token).Get("/api/v1/projects").MustStatus(http.StatusUnauthorized)
		a.Bearer(key.Token).Get("/api/v1/groups").MustStatus(http.StatusUnauthorized)

		// kops_ and a session are refused on the agent API.
		kops, err := app.CreateAPIKey(a.OrgCtx(s.OrgID), a.C.Meta, string(s.OrgID), "journey")
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		a.Bearer(kops).Get("/api/v1/projects").MustOK() // control: the kops_ key itself works
		a.Bearer(kops).Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)
		a.Admin().Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)
		a.Anon().Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)

		// Expired and revoked keys are 401.
		expired, err := a.MintAgentKeyErr(s.OrgID, s.AdminID, "expired", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors), time.Now().Add(-time.Minute))
		if err != nil {
			t.Fatalf("mint expired: %v", err)
		}
		a.Bearer(expired.Token).Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)
		revoked := a.MintAgentKey(s.OrgID, s.AdminID, "revoked", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors))
		a.Bearer(revoked.Token).Get("/api/v1/agent/whoami").MustOK()
		if err := a.C.Meta.RevokeAgentKey(a.OrgCtx(s.OrgID), s.OrgID, revoked.ID, s.AdminID, domain.AgentRevokeManual, time.Now()); err != nil {
			t.Fatalf("RevokeAgentKey: %v", err)
		}
		a.Bearer(revoked.Token).Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)

		// 60 a minute with bursts of 20: a tight loop hits 429.
		busy := a.MintAgentKey(s.OrgID, s.AdminID, "busy", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors))
		limited := 0
		for i := 0; i < auth429Calls; i++ {
			if a.Bearer(busy.Token).Get("/api/v1/agent/whoami").Code == http.StatusTooManyRequests {
				limited++
			}
		}
		if limited == 0 {
			t.Fatalf("%d rapid calls were never rate limited", auth429Calls)
		}
	})
}

// auth429Calls comfortably exceeds the burst of 20.
const auth429Calls = 30

// TestJourneyAgentUnroutedPathsAreJSON pins M1: an /api/v1/agent/* request no
// agent() registration claims must never fall through to the "/" catch-all
// and its 303 redirect to the HTML /login page — the trap an MCP client
// would otherwise walk straight into, ending up with a 200 HTML body where
// it expected JSON.
func TestJourneyAgentUnroutedPathsAreJSON(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		key := a.MintAgentKey(s.OrgID, s.AdminID, "unrouted",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalErrors))

		mustJSON401or404 := func(name string, req *http.Request) {
			t.Helper()
			resp := a.Bearer(key.Token).Do(req)
			if resp.Code == http.StatusSeeOther {
				t.Errorf("%s: got 303 (Location %q), want a JSON 401 or 404, never the login redirect", name, resp.Header.Get("Location"))
			}
			if resp.Code != http.StatusUnauthorized && resp.Code != http.StatusNotFound {
				t.Errorf("%s: status %d, want 401 or 404", name, resp.Code)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("%s: Content-Type %q, want application/json", name, ct)
			}
			resp.Contains(`"error":`)
		}
		mustJSON401or404("POST whoami (wrong method)", httptest.NewRequest(http.MethodPost, "/api/v1/agent/whoami", nil))
		mustJSON401or404("GET whoami/ (trailing slash)", httptest.NewRequest(http.MethodGet, "/api/v1/agent/whoami/", nil))
		mustJSON401or404("GET nope (unregistered path)", httptest.NewRequest(http.MethodGet, "/api/v1/agent/nope", nil))
		mustJSON401or404("OPTIONS whoami", httptest.NewRequest(http.MethodOptions, "/api/v1/agent/whoami", nil))

		// kagt_ presented on an HTML route: never a 200, and never the HTML
		// login page rendered as a 200 body. The session chain that route
		// runs under redirects unauthenticated callers, so 303 is what this
		// one actually returns; a 401 would also satisfy D5's isolation.
		htmlResp := a.Bearer(key.Token).Get("/projects")
		if htmlResp.Code != http.StatusSeeOther && htmlResp.Code != http.StatusUnauthorized {
			t.Errorf("kagt_ on GET /projects (HTML route): status %d, want 303 or 401", htmlResp.Code)
		}
		t.Logf("kagt_ on GET /projects (HTML route) observed status %d", htmlResp.Code)

		// A valid kagt_ plus an admin session cookie on the real whoami
		// route: AgentKeyMiddleware never reads the cookie, so the kagt_
		// principal answers and the cookie is simply ignored.
		mixed := httptest.NewRequest(http.MethodGet, "/api/v1/agent/whoami", nil)
		mixed.Header.Set("Authorization", "Bearer "+key.Token)
		mixed.AddCookie(&http.Cookie{Name: "sess", Value: a.Admin().Cookie()})
		rec := httptest.NewRecorder()
		a.Srv.Handler.ServeHTTP(rec, mixed)
		if rec.Code != http.StatusOK {
			t.Fatalf("kagt_ + admin session cookie: status %d, want 200 answering as the kagt_ key", rec.Code)
		}
		var who struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &who); err != nil || who.Name != "unrouted" {
			t.Errorf("kagt_ + admin session cookie: body %s, want the kagt_ key's own whoami (cookie ignored)", rec.Body.String())
		}

		// Out-of-scope ?project= is a 404 on this route too, same as
		// everywhere else an agent name a project outside its scope.
		a.Bearer(key.Token).Get("/api/v1/agent/whoami?project=does-not-exist").MustStatus(http.StatusNotFound)
	})
}

// Personal data and a credential the agent journeys send through real
// ingest. The credential is built by concatenation so secret scanners stay
// quiet.
const (
	agentEmail    = "alice.martin@example.com"
	agentUserID   = "user-4242"
	agentUsername = "alicem"
	agentUserIP   = "203.0.113.7"
	agentTextIP   = "198.51.100.23"
)

var agentBearerSecret = "abcDEF" + "123456789xyz"

// agentSecondProject adds project "agent-b" with its own ingest token to the
// seed org.
func agentSecondProject(t *testing.T, a *apptest.App, s *apptest.Seed) (domain.ProjectID, string) {
	t.Helper()
	const pid, token = domain.ProjectID("p_agent_b"), "agentbtoken0123456789abcdef"
	now := a.Clock.Advance(time.Minute)
	if err := a.C.Meta.CreateProject(a.OrgCtx(s.OrgID), &domain.Project{ID: pid, OrgID: s.OrgID, Slug: "agent-b", Name: "Agent B", CreatedAt: now}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := a.C.Meta.CreateIngestToken(a.OrgCtx(s.OrgID), &domain.IngestToken{ID: "tok_agent_b", OrgID: s.OrgID, ProjectID: pid, Token: token, CreatedAt: now}); err != nil {
		t.Fatalf("CreateIngestToken: %v", err)
	}
	return pid, token
}

// agentEvent is a Sentry store payload carrying personal data in the user
// interface and in free text, and a bearer credential in a header.
func agentEvent(eventID string) []byte {
	now := time.Now().UTC().Format(time.RFC3339)
	return []byte(`{"event_id":"` + eventID + `","timestamp":"` + now + `","level":"error","platform":"python",
		"message":"charge failed for ` + agentEmail + ` from ` + agentTextIP + `",
		"exception":{"values":[{"type":"CardDeclined","value":"declined","stacktrace":{"frames":[
			{"function":"charge","filename":"billing.py","lineno":12,"in_app":true,"vars":{"customer":"` + agentEmail + `"}}]}}]},
		"request":{"url":"https://shop.example/checkout","method":"POST",
			"headers":{"Authorization":"Bearer ` + agentBearerSecret + `","Content-Type":"application/json"}},
		"user":{"id":"` + agentUserID + `","email":"` + agentEmail + `","username":"` + agentUsername + `","ip_address":"` + agentUserIP + `"}}`)
}

// agentOnlyGroupKey reads the one group key the agent can see.
func agentOnlyGroupKey(t *testing.T, a *apptest.App, token string) string {
	t.Helper()
	var out struct {
		Groups []struct {
			GroupKey string `json:"group_key"`
		} `json:"groups"`
	}
	a.Bearer(token).Get("/api/v1/agent/groups").MustOK().JSON(&out)
	if len(out.Groups) != 1 {
		t.Fatalf("agent sees %d groups, want 1", len(out.Groups))
	}
	return out.Groups[0].GroupKey
}

// TestJourneyAgentErrorsAndLogsArePseudonymized drives real ingest, then reads
// it back as an agent: structured user fields and free text are tokens,
// tokens are stable within the org and differ across orgs, a raw key sees raw
// personal data but still no credential, and scope is enforced.
func TestJourneyAgentErrorsAndLogsArePseudonymized(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		a.Ingest().Store(s.DSNToken, agentEvent("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).MustStatus(http.StatusAccepted)
		a.Ingest().Store(s.DSNToken, agentEvent("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")).MustStatus(http.StatusAccepted)
		logTS := time.Now().UTC()
		logs := `{"events":[
			{"ts":"` + logTS.Format(time.RFC3339Nano) + `","level":"error","source":"checkout","raw":"payment failed for ` + agentEmail + ` from ` + agentTextIP + `"},
			{"ts":"` + logTS.Add(time.Millisecond).Format(time.RFC3339Nano) + `","level":"info","source":"checkout","raw":"retry scheduled"}]}`
		a.Ingest().Logs(s.DSNToken, "app", []byte(logs)).MustStatus(http.StatusAccepted)
		a.Ingest().Logs(s.DSNToken, "audit", []byte(`{"events":[{"level":"info","source":"admin","raw":"agent-journey-audit-line"}]}`)).MustStatus(http.StatusAccepted)

		projects := []domain.ProjectID{s.ProjectID}
		key := a.MintAgentKey(s.OrgID, s.AdminID, "pseudo", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors, domain.SignalLogsApp))
		groupKey := agentOnlyGroupKey(t, a, key.Token)

		detail := a.Bearer(key.Token).Get("/api/v1/agent/groups/" + groupKey + "?events=5").MustOK()
		detail.NotContains(agentEmail, agentUserID, `"`+agentUsername+`"`, agentUserIP, agentTextIP, agentBearerSecret)
		detail.Contains("‹email:", "‹user_id:", "‹username:", "‹ip:", "[Filtered]", "CardDeclined", "billing.py")
		var g struct {
			Events []struct {
				User struct {
					Email string `json:"email"`
				} `json:"user"`
				Message string `json:"message"`
			} `json:"events"`
		}
		detail.JSON(&g)
		if len(g.Events) != 2 || g.Events[0].User.Email == "" || g.Events[0].User.Email != g.Events[1].User.Email {
			t.Fatalf("same email must give the same token across events: %+v", g.Events)
		}
		token := g.Events[0].User.Email
		if !strings.Contains(g.Events[0].Message, token) {
			t.Errorf("free-text email token differs from the structured one: %q vs %q", g.Events[0].Message, token)
		}

		logsResp := a.Bearer(key.Token).Get("/api/v1/agent/logs?since=1h").MustOK()
		logsResp.Contains(token, "retry scheduled").NotContains(agentEmail, agentTextIP, "agent-journey-audit-line")
		a.Bearer(key.Token).Get("/api/v1/agent/logs?category=audit").MustStatus(http.StatusForbidden).Contains(`"signal":"logs:audit"`)
		a.Bearer(key.Token).Get("/api/v1/agent/logs/context?project="+s.ProjectSlug+"&category=app&source=checkout&ts="+
			url.QueryEscape(logTS.Format(time.RFC3339Nano))).MustOK().Contains("retry scheduled", token)

		// Scope: another project is a 404, by id or by slug, on every read.
		a.Bearer(key.Token).Get("/api/v1/agent/groups?project=" + string(projB)).MustStatus(http.StatusNotFound)
		a.Bearer(key.Token).Get("/api/v1/agent/groups?project=agent-b").MustStatus(http.StatusNotFound)
		a.Bearer(key.Token).Get("/api/v1/agent/groups/" + groupKey + "?project=agent-b").MustStatus(http.StatusNotFound)
		a.Bearer(key.Token).Get("/api/v1/agent/logs?project=agent-b").MustStatus(http.StatusNotFound)

		// A raw key sees the email; Shield still removed the credential.
		raw := a.MintAgentKey(s.OrgID, s.AdminID, "raw", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw, projects, domain.SignalErrors))
		a.Bearer(raw.Token).Get("/api/v1/agent/groups/"+groupKey).MustOK().
			Contains(agentEmail, agentUserIP, "[Filtered]").NotContains(agentBearerSecret, "‹email:")

		// Another org: the same email gives a different token.
		org2, uid2, token2 := agentSecondOrg(t, a)
		a.Ingest().Store(token2, agentEvent("cccccccccccccccccccccccccccccccc")).MustStatus(http.StatusAccepted)
		key2 := a.MintAgentKey(org2, uid2, "other-org", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{"p_org2"}, domain.SignalErrors))
		body2 := a.Bearer(key2.Token).Get("/api/v1/agent/groups/" + agentOnlyGroupKey(t, a, key2.Token)).MustOK().Body
		other := emailTokenRe.FindString(body2)
		if other == "" || other == token {
			t.Fatalf("org2 token %q must exist and differ from org1 token %q", other, token)
		}
	})
}

// TestJourneyAgentAlertsMonitorsHostsStatus covers the remaining read routes
// and the status orientation call, inside and outside scope.
func TestJourneyAgentAlertsMonitorsHostsStatus(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		ctx, now := a.OrgCtx(s.OrgID), time.Now().UTC()

		monID := domain.PingMonitorID("mon_agent_late")
		if err := a.C.Meta.UpsertPingMonitor(ctx, &domain.PingMonitor{
			ID: monID, OrgID: s.OrgID, ProjectID: s.ProjectID, Name: "nightly-backup", Kind: "cron",
			Token: "agentmontoken0123456789", ExpectedEvery: time.Hour, GraceWindow: time.Minute, CreatedAt: now.Add(-3 * time.Hour),
		}); err != nil {
			t.Fatalf("UpsertPingMonitor: %v", err)
		}
		for id, pid := range map[domain.AlertID]domain.ProjectID{"al_agent_a": s.ProjectID, "al_agent_b": projB} {
			al := &domain.Alert{
				ID: id, OrgID: s.OrgID, ProjectID: pid, Source: domain.AlertSourceTrigger, Severity: domain.SeverityCritical,
				Title: "agent journey " + string(id), DedupKey: string(id), OpenedAt: now, LastFiredAt: now, PolicyID: s.PolicyID,
			}
			if pid == s.ProjectID {
				al.MonitorID = &monID
			}
			if _, err := a.C.Meta.OpenAlert(ctx, al); err != nil {
				t.Fatalf("OpenAlert: %v", err)
			}
		}
		if _, err := a.C.Meta.UpsertHostSeen(ctx, s.OrgID, s.ProjectID, "agent-host-1", "db-1", now); err != nil {
			t.Fatalf("UpsertHostSeen: %v", err)
		}
		if err := a.C.Events.IngestMetrics(ctx, []domain.SystemMetric{{
			OrgID: s.OrgID, ProjectID: s.ProjectID, AgentID: "agent-host-1", Host: "db-1", Timestamp: now, CPUPct: 12, DiskPct: 95,
		}}); err != nil {
			t.Fatalf("IngestMetrics: %v", err)
		}

		projects := []domain.ProjectID{s.ProjectID}
		all := a.MintAgentKey(s.OrgID, s.AdminID, "ops", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects,
			domain.SignalAlerts, domain.SignalMonitors, domain.SignalHosts, domain.SignalErrors))
		ag := a.Bearer(all.Token)

		ag.Get("/api/v1/agent/alerts").MustOK().Contains("agent journey al_agent_a", `"monitor":"mon_agent_late"`).NotContains("al_agent_b")
		ag.Get("/api/v1/agent/alerts/al_agent_a").MustOK().Contains(`"timeline"`, `"id":"al_agent_a"`)
		ag.Get("/api/v1/agent/alerts/al_agent_b").MustStatus(http.StatusNotFound)
		ag.Get("/api/v1/agent/alerts?project=agent-b").MustStatus(http.StatusNotFound)
		ag.Get("/api/v1/agent/alerts?since=nonsense").MustStatus(http.StatusBadRequest).Contains(`"error":"bad_request"`)

		ag.Get("/api/v1/agent/monitors").MustOK().Contains(`"name":"nightly-backup"`, `"state":"late"`)
		ag.Get("/api/v1/agent/hosts").MustOK().Contains(`"hostname":"db-1"`, `"disk_pct":95`)

		var st map[string]json.RawMessage
		ag.Get("/api/v1/agent/status").MustOK().JSON(&st)
		for _, section := range []string{"alerts", "errors", "monitors", "hosts"} {
			if _, ok := st[section]; !ok {
				t.Errorf("status is missing the %s section", section)
			}
		}
		if !strings.Contains(string(st["alerts"]), `"open":1`) || !strings.Contains(string(st["monitors"]), "nightly-backup") ||
			!strings.Contains(string(st["hosts"]), "db-1") {
			t.Errorf("status content: %s", fmt.Sprint(st))
		}

		errorsOnly := a.MintAgentKey(s.OrgID, s.AdminID, "errors-only", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors))
		var st2 map[string]json.RawMessage
		a.Bearer(errorsOnly.Token).Get("/api/v1/agent/status").MustOK().JSON(&st2)
		for _, section := range []string{"alerts", "monitors", "hosts"} {
			if _, ok := st2[section]; ok {
				t.Errorf("status shows %s to a key without that signal", section)
			}
		}
		a.Bearer(errorsOnly.Token).Get("/api/v1/agent/alerts").MustStatus(http.StatusForbidden).
			Contains(`"error":"signal_not_granted"`, `"signal":"alerts"`)
	})
}

// agentSecondOrg creates org "org_agent2" with an owner, a project p_org2 and
// an ingest token, and returns the org, the owner and the token.
func agentSecondOrg(t *testing.T, a *apptest.App) (domain.OrgID, domain.UserID, string) {
	t.Helper()
	const org, uid, token = domain.OrgID("org_agent2"), domain.UserID("u_agent2"), "org2token0123456789abcdefgh"
	now := a.Clock.Now()
	if err := a.C.Meta.CreateOrg(a.Ctx(), &domain.Org{ID: org, Name: "Agent Two", Plan: "self_hosted", CreatedAt: now}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if err := a.C.Meta.CreateUser(a.Ctx(), &domain.User{ID: uid, Email: "owner2@example.com", CreatedAt: now}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	ctx := a.OrgCtx(org)
	if err := a.C.Meta.AddMembership(ctx, &domain.Membership{OrgID: org, UserID: uid, Role: domain.RoleOwner, JoinedAt: now, Source: "manual"}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	if err := a.C.Meta.CreateProject(ctx, &domain.Project{ID: "p_org2", OrgID: org, Slug: "org2", Name: "Org Two", CreatedAt: now}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := a.C.Meta.CreateIngestToken(ctx, &domain.IngestToken{ID: "tok_org2", OrgID: org, ProjectID: "p_org2", Token: token, CreatedAt: now}); err != nil {
		t.Fatalf("CreateIngestToken: %v", err)
	}
	return org, uid, token
}

type agentAuditRowView struct {
	status    int
	outputSHA string
	output    []byte
	bytes     int64
	truncated bool
	input     string
	rows      int
}

func agentAuditRows(t *testing.T, a *apptest.App, org domain.OrgID, id domain.AgentKeyID) []agentAuditRowView {
	t.Helper()
	rows, err := a.C.Meta.ListAgentAudit(a.OrgCtx(org), org, id, 200)
	if err != nil {
		t.Fatalf("ListAgentAudit: %v", err)
	}
	out := make([]agentAuditRowView, 0, len(rows))
	for _, r := range rows {
		v := agentAuditRowView{status: r.Status, outputSHA: r.OutputSHA256, bytes: r.OutputBytes, truncated: r.OutputTruncated, input: r.InputJSON, rows: r.RowCount}
		if len(r.OutputGz) > 0 {
			zr, err := gzip.NewReader(bytes.NewReader(r.OutputGz))
			if err != nil {
				t.Fatalf("gunzip: %v", err)
			}
			if v.output, err = io.ReadAll(zr); err != nil {
				t.Fatalf("gunzip: %v", err)
			}
		}
		out = append(out, v)
	}
	return out
}

// TestJourneyAgentAuditLog pins D11: one row per call, holding the exact bytes
// the agent received, inputs through Shield and Lens, a truncation flag past
// 256 KB, coalesced 429s, and pruning at agent_audit_days.
func TestJourneyAgentAuditLog(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		a.Ingest().Store(s.DSNToken, agentEvent("dddddddddddddddddddddddddddddddd")).MustStatus(http.StatusAccepted)
		projects := []domain.ProjectID{s.ProjectID}
		key := a.MintAgentKey(s.OrgID, s.AdminID, "audited", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors, domain.SignalLogsApp))
		groupKey := agentOnlyGroupKey(t, a, key.Token) // call 1

		detail := a.Bearer(key.Token).Get("/api/v1/agent/groups/" + groupKey) // call 2
		detail.MustOK()
		a.Bearer(key.Token).Get("/api/v1/agent/logs?q=" + url.QueryEscape("Bearer "+agentBearerSecret) + "&level=" + url.QueryEscape(agentEmail)).MustOK() // call 3
		a.Bearer(key.Token).Get("/api/v1/agent/alerts").MustStatus(http.StatusForbidden)                                                                   // call 4
		a.Bearer(key.Token).Get("/api/v1/agent/groups?project=nope").MustStatus(http.StatusNotFound)                                                       // call 5

		rows := agentAuditRows(t, a, s.OrgID, key.ID)
		if len(rows) != 5 {
			t.Fatalf("%d audit rows, want one per call (5)", len(rows))
		}
		byStatus := map[int]int{}
		for _, r := range rows {
			byStatus[r.status]++
		}
		if byStatus[200] != 3 || byStatus[403] != 1 || byStatus[404] != 1 {
			t.Fatalf("audit statuses = %v, want 3×200, 1×403, 1×404", byStatus)
		}
		var detailRow *agentAuditRowView
		for i := range rows {
			if bytes.Equal(rows[i].output, []byte(detail.Body)) {
				detailRow = &rows[i]
			}
			if strings.Contains(rows[i].input, agentBearerSecret) || strings.Contains(rows[i].input, agentEmail) {
				t.Errorf("audit input kept a credential or an email: %s", rows[i].input)
			}
		}
		if detailRow == nil {
			t.Fatal("no audit row holds the exact group detail body")
		}
		sum := sha256.Sum256([]byte(detail.Body))
		if detailRow.outputSHA != hex.EncodeToString(sum[:]) || detailRow.bytes != int64(len(detail.Body)) || detailRow.truncated || detailRow.rows != 1 {
			t.Errorf("detail row sha/bytes/truncated/rows = %s/%d/%v/%d", detailRow.outputSHA, detailRow.bytes, detailRow.truncated, detailRow.rows)
		}
		if bytes.Contains(detailRow.output, []byte(agentEmail)) || !bytes.Contains(detailRow.output, []byte("‹email:")) {
			t.Error("the pseudonymized key's audit output must hold tokens, not the email")
		}

		// An output over 256 KB is kept truncated, flagged, hashed in full.
		line := strings.Repeat("x", 3000)
		var batch strings.Builder
		batch.WriteString(`{"events":[`)
		for i := 0; i < 100; i++ {
			if i > 0 {
				batch.WriteString(",")
			}
			fmt.Fprintf(&batch, `{"level":"info","source":"bulk","raw":"%03d %s"}`, i, line)
		}
		batch.WriteString("]}")
		a.Ingest().Logs(s.DSNToken, "app", []byte(batch.String())).MustStatus(http.StatusAccepted)
		big := a.MintAgentKey(s.OrgID, s.AdminID, "big", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw, projects, domain.SignalLogsApp))
		bigResp := a.Bearer(big.Token).Get("/api/v1/agent/logs?limit=200").MustOK()
		if len(bigResp.Body) <= 256<<10 {
			t.Fatalf("response is %d bytes; the fixture must exceed 256 KB", len(bigResp.Body))
		}
		bigRows := agentAuditRows(t, a, s.OrgID, big.ID)
		bigSum := sha256.Sum256([]byte(bigResp.Body))
		if len(bigRows) != 1 || !bigRows[0].truncated || bigRows[0].bytes != int64(len(bigResp.Body)) ||
			len(bigRows[0].output) != 256<<10 || bigRows[0].outputSHA != hex.EncodeToString(bigSum[:]) {
			t.Fatalf("big row: n=%d truncated=%v bytes=%d kept=%d", len(bigRows), bigRows[0].truncated, bigRows[0].bytes, len(bigRows[0].output))
		}

		// A 429 burst leaves at most one row per minute.
		busy := a.MintAgentKey(s.OrgID, s.AdminID, "busy", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, projects, domain.SignalErrors))
		for i := 0; i < auth429Calls; i++ {
			a.Bearer(busy.Token).Get("/api/v1/agent/whoami")
		}
		tooMany := 0
		for _, r := range agentAuditRows(t, a, s.OrgID, busy.ID) {
			if r.status == http.StatusTooManyRequests {
				tooMany++
			}
		}
		if tooMany != 1 {
			t.Fatalf("%d audit rows for the 429 burst, want 1", tooMany)
		}

		// Prune removes rows older than agent_audit_days (15 here).
		pol, err := a.C.Meta.GetRetentionPolicy(a.OrgCtx(s.OrgID), s.OrgID)
		if err != nil {
			def := domain.DefaultSelfHosted(s.OrgID, a.Clock.Now())
			pol = &def
		}
		pol.AgentAuditDays = 15
		if err := a.C.Meta.UpsertRetentionPolicy(a.OrgCtx(s.OrgID), pol); err != nil {
			t.Fatalf("UpsertRetentionPolicy: %v", err)
		}
		a.Clock.Set(time.Now().Add(14 * 24 * time.Hour))
		a.TickPruner()
		if n := len(agentAuditRows(t, a, s.OrgID, key.ID)); n != 5 {
			t.Fatalf("after 14 days: %d rows, want 5 kept", n)
		}
		a.Clock.Set(time.Now().Add(16 * 24 * time.Hour))
		a.TickPruner()
		if n := len(agentAuditRows(t, a, s.OrgID, key.ID)); n != 0 {
			t.Fatalf("after 16 days: %d rows, want 0", n)
		}
	})
}

// TestJourneyAgentKeyFollowsItsOwner pins D8: a key never exceeds its
// creator's current rights and dies with their membership.
func TestJourneyAgentKeyFollowsItsOwner(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, tokenB := agentSecondProject(t, a, s)
		a.Ingest().Store(s.DSNToken, agentEvent("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")).MustStatus(http.StatusAccepted)
		a.Ingest().Store(tokenB, agentEvent("ffffffffffffffffffffffffffffffff")).MustStatus(http.StatusAccepted)
		both := []domain.ProjectID{s.ProjectID, projB}

		// Demote responder -> viewer: the triage key keeps reading, as read.
		responder := a.CreateUser("agent-responder@example.com", "responder-pass-123", domain.RoleResponder)
		triage := a.MintAgentKey(s.OrgID, responder, "triage", agentGrant(domain.AgentAccessTriage, domain.AgentPrivacyPseudonymize, both, domain.SignalErrors))
		a.Bearer(triage.Token).Get("/api/v1/agent/whoami").MustOK().Contains(`"access":"triage"`)
		a.SetMemberRole(s.OrgID, responder, domain.RoleViewer)
		a.Bearer(triage.Token).Get("/api/v1/agent/whoami").MustOK().Contains(`"access":"read"`)
		a.Bearer(triage.Token).Get("/api/v1/agent/groups").MustOK()

		// Restrict the creator to project A: B becomes a 404.
		a.Bearer(triage.Token).Get("/api/v1/agent/groups?project=agent-b").MustOK()
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, responder, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		a.Bearer(triage.Token).Get("/api/v1/agent/groups?project=agent-b").MustStatus(http.StatusNotFound)
		a.Bearer(triage.Token).Get("/api/v1/agent/groups?project=" + s.ProjectSlug).MustOK()

		// Demote admin -> responder: the raw key now returns tokens.
		admin := a.CreateUser("agent-admin@example.com", "admin-pass-12345", domain.RoleAdmin)
		raw := a.MintAgentKey(s.OrgID, admin, "raw", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw, both, domain.SignalErrors))
		groupKey := agentOnlyGroupKeyIn(t, a, raw.Token, s.ProjectSlug)
		a.Bearer(raw.Token).Get("/api/v1/agent/groups/" + groupKey + "?project=" + s.ProjectSlug).MustOK().Contains(agentEmail)
		a.SetMemberRole(s.OrgID, admin, domain.RoleResponder)
		a.Bearer(raw.Token).Get("/api/v1/agent/groups/" + groupKey + "?project=" + s.ProjectSlug).MustOK().
			NotContains(agentEmail).Contains("‹email:")

		// Remove the creator: 401, and the key says why.
		if err := a.C.Meta.RemoveMembership(a.OrgCtx(s.OrgID), s.OrgID, admin); err != nil {
			t.Fatalf("RemoveMembership: %v", err)
		}
		a.Bearer(raw.Token).Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)
		k, err := a.C.Meta.GetAgentKey(a.OrgCtx(s.OrgID), s.OrgID, raw.ID)
		if err != nil || k.RevokedAt == nil || k.RevokeReason != domain.AgentRevokeMemberRemoved {
			t.Fatalf("removed owner's key = %+v, %v; want revoked with member_removed", k, err)
		}

		// GrantAllowed refuses what the creator could not use.
		if _, err := a.MintAgentKeyErr(s.OrgID, responder, "raw-by-viewer", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw, []domain.ProjectID{s.ProjectID}, domain.SignalErrors), time.Time{}); !errors.Is(err, domain.ErrAgentGrant) {
			t.Errorf("raw key by a non-admin: err = %v, want ErrAgentGrant", err)
		}
		if _, err := a.MintAgentKeyErr(s.OrgID, responder, "hidden-project", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{projB}, domain.SignalErrors), time.Time{}); !errors.Is(err, domain.ErrAgentGrant) {
			t.Errorf("key for a project the creator cannot see: err = %v, want ErrAgentGrant", err)
		}
	})
}

// agentOnlyGroupKeyIn reads the one group key the agent sees in project.
func agentOnlyGroupKeyIn(t *testing.T, a *apptest.App, token, project string) string {
	t.Helper()
	var out struct {
		Groups []struct {
			GroupKey string `json:"group_key"`
		} `json:"groups"`
	}
	a.Bearer(token).Get("/api/v1/agent/groups?project=" + project).MustOK().JSON(&out)
	if len(out.Groups) != 1 {
		t.Fatalf("agent sees %d groups in %s, want 1", len(out.Groups), project)
	}
	return out.Groups[0].GroupKey
}
