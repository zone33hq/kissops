// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

var agentsTokenRe = regexp.MustCompile(`kagt_[A-Za-z0-9_-]{32}`)

// agentsForm is the create form for one project with errors and logs:app,
// read, pseudonymized, 30 days; extra replaces whole fields.
func agentsForm(name string, project domain.ProjectID, extra url.Values) url.Values {
	form := url.Values{
		"name": {name}, "project_id": {string(project)}, "signal": {domain.SignalErrors, domain.SignalLogsApp},
		"access": {"read"}, "privacy": {"pseudonymize"}, "days": {"30"},
	}
	for k, v := range extra {
		form[k] = v
	}
	return form
}

// agentsKeyID returns the id of the org's one key named name.
func agentsKeyID(t *testing.T, a *apptest.App, org domain.OrgID, name string) string {
	t.Helper()
	keys, err := a.C.Meta.ListAgentKeys(a.OrgCtx(org), org, "")
	if err != nil {
		t.Fatalf("ListAgentKeys: %v", err)
	}
	for _, k := range keys {
		if k.Name == name {
			return string(k.ID)
		}
	}
	t.Fatalf("no agent key named %q", name)
	return ""
}

// TestJourneyAgentsPages pins Settings → Agents for every role: the form
// offers what GrantAllowed accepts, the token shows once with its snippets,
// the list follows D8, and revoke is the key owner's or an owner/admin's.
func TestJourneyAgentsPages(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		viewerID := a.CreateUser("ui-viewer@example.com", "viewer-pass-12345", domain.RoleViewer)
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, viewerID, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		responderID := a.CreateUser("ui-responder@example.com", "responder-pass-12345", domain.RoleResponder)
		a.CreateUser("ui-other@example.com", "other-pass-1234567", domain.RoleResponder)
		viewer := a.Login("ui-viewer@example.com", "viewer-pass-12345")
		responder := a.Login("ui-responder@example.com", "responder-pass-12345")
		other := a.Login("ui-other@example.com", "other-pass-1234567")
		owner := a.Admin()

		// Every member reaches the page from the Settings menu, and the form
		// offers only what GrantAllowed accepts.
		responder.Get("/settings/agents").MustOK().
			Contains(`href="/settings/agents"`, `href="/settings/agents/new"`).NotContains("All agent activity")
		viewerForm := viewer.Get("/settings/agents/new").MustOK()
		viewerForm.Contains(`value="`+string(s.ProjectID)+`"`, "Data read with this key is sent to the AI provider your agent uses",
			"Names and addresses in free text are not detected").
			NotContains(`value="`+string(projB)+`"`, `value="triage"`, `value="raw"`)
		if n := len(viewerForm.Select(`input[name="signal"][checked]`)); n != len(domain.AgentSignals)-1 {
			t.Errorf("%d signals ticked by default, want all but logs:audit", n)
		}
		if len(viewerForm.Select(`input[name="signal"][value="logs:audit"][checked]`)) != 0 {
			t.Error("logs:audit must be unticked by default")
		}
		responder.Get("/settings/agents/new").MustOK().Contains(`value="triage"`).NotContains(`value="raw"`)
		owner.Get("/settings/agents/new").MustOK().Contains(`value="triage"`, `value="raw"`, "Only with a model you run yourself")

		// A viewer creates a read key: the token is on this one page, with the
		// three snippets, and never cached.
		created := viewer.PostForm("/settings/agents", agentsForm("viewer-laptop", s.ProjectID, nil)).MustOK()
		if cc := created.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("created page Cache-Control = %q, want no-store", cc)
		}
		token := agentsTokenRe.FindString(created.Body)
		if token == "" {
			t.Fatalf("no kagt_ token on the created page: %s", created.Body)
		}
		created.Contains("-e KISSOPS_AGENT_TOKEN="+token+" -- kissops-cli mcp", htmlText(`"mcpServers"`),
			htmlText(`"KISSOPS_AGENT_TOKEN": "`+token+`"`), "KISSOPS_AGENT_TOKEN="+token,
			// I1: a refresh or a bfcache restore of this page must not re-POST
			// and mint a second key.
			"history.replaceState(null, '', '/settings/agents')", "addEventListener('pageshow'")
		a.Bearer(token).Get("/api/v1/agent/whoami").MustOK()
		viewer.Get("/settings/agents").MustOK().Contains("viewer-laptop", "Pseudonymized").NotContains(token)

		// Refusals re-render the form with the reason and create nothing.
		viewer.PostForm("/settings/agents", agentsForm("sneaky", projB, nil)).MustStatus(http.StatusBadRequest).Contains("unknown project")
		responder.PostForm("/settings/agents", agentsForm("raw", s.ProjectID, url.Values{"privacy": {"raw"}})).
			MustStatus(http.StatusBadRequest).Contains("raw needs admin or above")
		if keys, err := a.C.Meta.ListAgentKeys(a.OrgCtx(s.OrgID), s.OrgID, ""); err != nil || len(keys) != 1 {
			t.Fatalf("keys after the refusals = %d, %v; want only viewer-laptop", len(keys), err)
		}

		// A responder's key for A and B, then the responder is restricted to
		// A: the list flags the key as reduced and hides B's name.
		responder.PostForm("/settings/agents", agentsForm("responder-ci", s.ProjectID, url.Values{
			"project_id": {string(s.ProjectID), string(projB)}, "access": {"triage"},
		})).MustOK()
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, responderID, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		responder.Get("/settings/agents").MustOK().Contains("responder-ci", "reduced", "+1 hidden").NotContains("viewer-laptop", "agent-b")

		// Owners and admins see every key, and RAW stands out.
		owner.PostForm("/settings/agents", agentsForm("owner-raw", s.ProjectID, url.Values{"privacy": {"raw"}})).MustOK()
		ownerList := owner.Get("/settings/agents").MustOK()
		ownerList.Contains("viewer-laptop", "responder-ci", "owner-raw", "RAW", "All agent activity")
		if n := len(ownerList.Select("tr[data-key]")); n != 3 {
			t.Errorf("owner's list has %d rows, want 3", n)
		}

		// Revoke: another member gets 404; the key's owner and an owner/admin may.
		viewerKey := agentsKeyID(t, a, s.OrgID, "viewer-laptop")
		other.PostForm("/settings/agents/"+viewerKey+"/revoke", nil).MustStatus(http.StatusNotFound)
		if loc := viewer.PostForm("/settings/agents/"+viewerKey+"/revoke", nil).MustRedirect().Header.Get("Location"); loc != "/settings/agents?revoked=1" {
			t.Errorf("revoke redirects to %q", loc)
		}
		a.Bearer(token).Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)
		revokedPage := viewer.Get("/settings/agents?revoked=1").MustOK()
		revokedPage.Contains("Key revoked", "revoked")
		// A revoked (or expired) row is greyed out in full: one muted class
		// on the row itself, so no descendant's own badge colour can escape
		// it.
		if cls := revokedPage.Attr(`tr[data-key="`+viewerKey+`"]`, "class"); !strings.Contains(cls, "opacity-50") {
			t.Errorf("revoked row class = %q, want opacity-50", cls)
		}
		owner.PostForm("/settings/agents/"+agentsKeyID(t, a, s.OrgID, "responder-ci")+"/revoke", nil).MustRedirect()
	})
}

// TestJourneyAgentsPreview pins the trust moment: for the form as it stands,
// the latest error event and log lines of the first ticked project, as stored
// and exactly as the key would send them. No key is created.
func TestJourneyAgentsPreview(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, tokenB := agentSecondProject(t, a, s)
		a.Ingest().Store(tokenB, agentEvent("abababababababababababababababab")).MustStatus(http.StatusAccepted)
		a.Ingest().Logs(tokenB, "app", []byte(`{"events":[{"level":"info","source":"web","raw":"login ok for `+agentEmail+`"}]}`)).
			MustStatus(http.StatusAccepted)
		scopedID := a.CreateUser("preview-scoped@example.com", "scoped-pass-12345", domain.RoleResponder)
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, scopedID, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		a.CreateUser("preview-dev@example.com", "dev-pass-1234567", domain.RoleResponder)
		dev := a.Login("preview-dev@example.com", "dev-pass-1234567")
		scoped := a.Login("preview-scoped@example.com", "scoped-pass-12345")
		preview := func(sess *apptest.Session, form url.Values) *apptest.Resp {
			req := httptestForm("/settings/agents/preview", form)
			req.Header.Set("HX-Request", "true")
			return sess.Do(req)
		}

		dev.Get("/settings/agents/new").MustOK().Contains(`hx-post="/settings/agents/preview"`, `id="agent-preview"`)

		// Pseudonymized: the stored side holds the email, the sent side its
		// token, the same token for the error and the log line. Shield already
		// removed the credential at ingest.
		r := preview(dev, agentsForm("preview", projB, nil)).MustOK().NotContains("<html", agentBearerSecret)
		r.Contains("What this key sees", "Latest error event", "Last log lines")
		blocks := r.Select("pre")
		if len(blocks) != 4 {
			t.Fatalf("%d JSON blocks, want 4 (stored and sent, for errors and logs)", len(blocks))
		}
		for i, text := range blocks {
			sent := i%2 == 1 // stored, sent, stored, sent
			if hasEmail := strings.Contains(text, agentEmail); hasEmail == sent {
				t.Errorf("block %d (sent to the agent: %v) holds the email: %v, want %v:\n%s", i, sent, hasEmail, !sent, text)
			}
		}
		if tok := emailTokenRe.FindString(blocks[1]); tok == "" || tok != emailTokenRe.FindString(blocks[3]) {
			t.Errorf("error token %q and log token %q must be the same non-empty pseudonym", tok, emailTokenRe.FindString(blocks[3]))
		}

		// Raw previews raw only for someone who may grant raw.
		preview(dev, agentsForm("preview", projB, url.Values{"privacy": {"raw"}})).MustOK().Contains("‹email:")
		preview(a.Admin(), agentsForm("preview", projB, url.Values{"privacy": {"raw"}})).MustOK().NotContains("‹email:")

		// Unticked signals say so.
		preview(dev, agentsForm("preview", projB, url.Values{"signal": {domain.SignalMonitors}})).MustOK().
			Contains("Errors are not ticked", "No log category is ticked").NotContains(agentEmail)
		// A project the member cannot see previews nothing.
		preview(scoped, agentsForm("preview", projB, nil)).MustOK().Contains("Tick a project").NotContains(agentEmail)

		if keys, err := a.C.Meta.ListAgentKeys(a.OrgCtx(s.OrgID), s.OrgID, ""); err != nil || len(keys) != 0 {
			t.Fatalf("the preview created %d keys (%v), want none", len(keys), err)
		}
	})
}

var agentsCallRe = regexp.MustCompile(`data-call="(aud_[A-Za-z0-9_-]+)"`)

// agentsCallIDs returns the audit row ids an activity page lists, in order.
func agentsCallIDs(r *apptest.Resp) []string {
	out := []string{}
	for _, m := range agentsCallRe.FindAllStringSubmatch(r.Body, -1) {
		out = append(out, m[1])
	}
	return out
}

// agentsSameIDs compares two id lists as sets.
func agentsSameIDs(got []string, want ...string) bool {
	g, w := slices.Clone(got), slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	return slices.Equal(g, w)
}

// TestJourneyAgentsActivity pins D11 on the audit pages: who sees which
// calls, the four filters, and the row expand with the exact output.
func TestJourneyAgentsActivity(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, tokenB := agentSecondProject(t, a, s)
		a.Ingest().Store(s.DSNToken, agentEvent("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd")).MustStatus(http.StatusAccepted)
		a.Ingest().Store(tokenB, agentEvent("dcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdc")).MustStatus(http.StatusAccepted)
		both := []domain.ProjectID{s.ProjectID, projB}
		devID := a.CreateUser("act-dev@example.com", "dev-pass-1234567", domain.RoleResponder)
		a.CreateUser("act-other@example.com", "other-pass-1234567", domain.RoleResponder)
		adminID := a.CreateUser("act-admin@example.com", "admin-pass-1234567", domain.RoleAdmin)
		devKey := a.MintAgentKey(s.OrgID, devID, "dev-laptop", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, both, domain.SignalErrors))
		ownerKey := a.MintAgentKey(s.OrgID, s.AdminID, "owner-ci", agentGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw, both, domain.SignalErrors))

		call := func(token, path, tool string) *apptest.Resp {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("X-KissOPS-Tool", tool)
			req.Header.Set("X-KissOPS-Client", "journey/1.0")
			return a.Bearer(token).Do(req)
		}
		call(devKey.Token, "/api/v1/agent/groups?project="+s.ProjectSlug, "kissops_errors_list").MustOK()
		call(devKey.Token, "/api/v1/agent/groups?project=agent-b", "kissops_errors_list").MustOK()
		call(devKey.Token, "/api/v1/agent/whoami", "kissops_whoami").MustOK()
		call(devKey.Token, "/api/v1/agent/alerts", "kissops_alerts_list").MustStatus(http.StatusForbidden)
		call(ownerKey.Token, "/api/v1/agent/groups?project="+s.ProjectSlug, "kissops_errors_list").MustOK()

		// Which stored row is which call.
		devRows, err := a.C.Meta.ListAgentAuditCalls(a.OrgCtx(s.OrgID), domain.AgentAuditQuery{OrgID: s.OrgID, KeyID: devKey.ID})
		if err != nil || len(devRows) != 4 {
			t.Fatalf("dev key rows = %d, %v; want 4", len(devRows), err)
		}
		var devA, devB, devWhoami, devDenied string
		for _, r := range devRows {
			switch {
			case r.Route == "GET /api/v1/agent/whoami":
				devWhoami = r.ID
			case r.Route == "GET /api/v1/agent/alerts":
				devDenied = r.ID
			case r.ProjectID == s.ProjectID:
				devA = r.ID
			case r.ProjectID == projB:
				devB = r.ID
			}
		}
		ownerRows, err := a.C.Meta.ListAgentAuditCalls(a.OrgCtx(s.OrgID), domain.AgentAuditQuery{OrgID: s.OrgID, KeyID: ownerKey.ID})
		if err != nil || len(ownerRows) != 1 || devA == "" || devB == "" || devWhoami == "" || devDenied == "" {
			t.Fatalf("owner rows = %d, %v; dev rows A=%q B=%q whoami=%q denied=%q", len(ownerRows), err, devA, devB, devWhoami, devDenied)
		}
		ownerA := ownerRows[0].ID

		dev := a.Login("act-dev@example.com", "dev-pass-1234567")
		other := a.Login("act-other@example.com", "other-pass-1234567")
		admin := a.Login("act-admin@example.com", "admin-pass-1234567")
		owner := a.Admin()
		keyPage := func(id domain.AgentKeyID) string { return "/settings/agents/" + string(id) + "/activity" }

		// The key owner sees their key's calls, and nothing else.
		devPage := dev.Get(keyPage(devKey.ID)).MustOK()
		if ids := agentsCallIDs(devPage); !agentsSameIDs(ids, devA, devB, devWhoami, devDenied) {
			t.Errorf("owner of the key sees %v", ids)
		}
		devPage.Contains("kissops_errors_list", "journey/1.0", "agent-b")
		dev.Get(keyPage(ownerKey.ID)).MustStatus(http.StatusNotFound)
		dev.Get("/settings/agents/activity").MustStatus(http.StatusNotFound)
		dev.Get("/settings/agents/agk_missing/activity").MustStatus(http.StatusNotFound)
		other.Get(keyPage(devKey.ID)).MustStatus(http.StatusNotFound)

		// Owners and admins see every key's calls, org-wide and per key.
		for _, sess := range []*apptest.Session{owner, admin} {
			if ids := agentsCallIDs(sess.Get("/settings/agents/activity").MustOK()); !agentsSameIDs(ids, devA, devB, devWhoami, devDenied, ownerA) {
				t.Errorf("a manager sees %v org-wide", ids)
			}
			sess.Get(keyPage(devKey.ID)).MustOK()
		}

		// Filters: key, tool (header or route), status, since.
		filtered := func(query string) []string {
			return agentsCallIDs(owner.Get("/settings/agents/activity?" + query).MustOK())
		}
		for query, want := range map[string][]string{
			"key=" + string(ownerKey.ID):                          {ownerA},
			"tool=kissops_whoami":                                 {devWhoami},
			"tool=" + url.QueryEscape("GET /api/v1/agent/alerts"): {devDenied},
			"status=denied":                                       {devDenied},
			"status=ok&key=" + string(devKey.ID):                  {devA, devB, devWhoami},
			"since=1h":                                            {devA, devB, devWhoami, devDenied, ownerA},
			"status=error":                                        {},
		} {
			if ids := filtered(query); !agentsSameIDs(ids, want...) {
				t.Errorf("filter %s lists %v, want %v", query, ids, want)
			}
		}
		owner.Get("/settings/agents/activity?status=weird").MustStatus(http.StatusBadRequest)

		// The row expand: input and decompressed output, with the privacy the
		// call actually had. The row must be under the key named in the URL.
		expand := func(sess *apptest.Session, key domain.AgentKeyID, id string) *apptest.Resp {
			req := httptest.NewRequest(http.MethodGet, keyPage(key)+"/"+id, nil)
			req.Header.Set("HX-Request", "true")
			return sess.Do(req)
		}
		expand(dev, devKey.ID, devA).MustOK().NotContains("<html").
			Contains("Pseudonymized output", htmlText(`"groups"`), htmlText(`"project": [`))
		expand(owner, ownerKey.ID, ownerA).MustOK().Contains("RAW output")
		expand(dev, ownerKey.ID, ownerA).MustStatus(http.StatusNotFound)
		expand(other, devKey.ID, devA).MustStatus(http.StatusNotFound)
		expand(owner, ownerKey.ID, devA).MustStatus(http.StatusNotFound)
		expand(owner, devKey.ID, "aud_missing").MustStatus(http.StatusNotFound)

		// D11: every viewer only sees calls about projects they can see now.
		// An admin restricted to A loses B's calls and the calls naming none.
		// SetMemberProjectScope refuses to scope a manager outright
		// (sqlstore.ErrCannotScopeManager: a deliberate guard against locking
		// an owner/admin out of the settings they administer), and the
		// product has no role-change endpoint today (apptest.SetMemberRole's
		// doc), so a restricted admin cannot arise from any product flow.
		// canSeeCall must still enforce D11 for that combination in defense
		// of a future role-change feature (see TestAgentViewerCanSeeCall's
		// scopedAdmin case), so this constructs it the same way other
		// journeys build states the product cannot reach on its own: demote,
		// scope, promote back, all through the test-only SetMemberRole.
		a.SetMemberRole(s.OrgID, adminID, domain.RoleResponder)
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, adminID, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope admin: %v", err)
		}
		a.SetMemberRole(s.OrgID, adminID, domain.RoleAdmin)
		restricted := admin.Get("/settings/agents/activity").MustOK().Contains("Your access is limited to some projects")
		if ids := agentsCallIDs(restricted); !agentsSameIDs(ids, devA, ownerA) {
			t.Errorf("an admin restricted to A sees %v", ids)
		}
		expand(admin, devKey.ID, devB).MustStatus(http.StatusNotFound)
		expand(admin, devKey.ID, devWhoami).MustStatus(http.StatusNotFound)
		expand(admin, devKey.ID, devA).MustOK()
		// The same for a key owner restricted after the calls.
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, devID, []domain.ProjectID{projB}); err != nil {
			t.Fatalf("SetMemberProjectScope dev: %v", err)
		}
		if ids := agentsCallIDs(dev.Get(keyPage(devKey.ID)).MustOK()); !agentsSameIDs(ids, devB) {
			t.Errorf("a key owner restricted to B sees %v", ids)
		}
	})
}

// TestJourneyAgentsActivityPages pins the cursor: 50 calls a page, newest
// first, id breaking ties, no call shown twice or skipped across pages.
func TestJourneyAgentsActivityPages(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		key := a.MintAgentKey(s.OrgID, s.AdminID, "busy-ci",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalErrors))
		base := time.Now().UTC()
		// 60 calls in threes sharing a timestamp: the tie at calls 48–50
		// straddles the page boundary.
		for i := 0; i < 60; i++ {
			if err := a.C.Meta.InsertAgentAudit(a.OrgCtx(s.OrgID), &domain.AgentAuditRow{
				ID: fmt.Sprintf("aud_page_%02d", i), OrgID: s.OrgID, KeyID: key.ID, OwnerUserID: s.AdminID,
				Timestamp: base.Add(-time.Duration(i-i%3) * time.Second), Method: "GET", Route: "GET /api/v1/agent/status",
				ProjectID: s.ProjectID, InputJSON: "{}", Status: 200, Privacy: "pseudonymize",
			}); err != nil {
				t.Fatalf("InsertAgentAudit: %v", err)
			}
		}
		var want []string
		for g := 0; g < 20; g++ {
			for j := 2; j >= 0; j-- {
				want = append(want, fmt.Sprintf("aud_page_%02d", g*3+j))
			}
		}
		first := a.Admin().Get("/settings/agents/" + string(key.ID) + "/activity").MustOK()
		next := first.Attr("#agent-activity-next", "href")
		page1 := agentsCallIDs(first)
		if len(page1) != 50 || next == "" {
			t.Fatalf("page 1: %d rows, next %q; want 50 and a link", len(page1), next)
		}
		second := a.Admin().Get(next).MustOK()
		page2 := agentsCallIDs(second)
		if len(page2) != 10 || second.Attr("#agent-activity-next", "href") != "" {
			t.Fatalf("page 2: %d rows, next %q; want 10 and no link", len(page2), second.Attr("#agent-activity-next", "href"))
		}
		if got := append(page1, page2...); !slices.Equal(got, want) {
			t.Errorf("pages = %v, want %v", got, want)
		}
		a.Admin().Get("/settings/agents/" + string(key.ID) + "/activity?cursor=bogus").MustStatus(http.StatusBadRequest)
	})
}

// TestJourneyAgentsActivityPagesCarryFilters pins the org-wide "Older calls"
// link: every filter the request carried (key, tool, status) rides along to
// the next page, and since is resolved to an absolute RFC3339 timestamp
// rather than carried as the relative value the user picked -- so fetching
// the link later does not slide the window's start forward and silently
// drop calls that were in the original window.
func TestJourneyAgentsActivityPagesCarryFilters(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		key := a.MintAgentKey(s.OrgID, s.AdminID, "busy-ci",
			agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalErrors))
		base := time.Now().UTC()
		for i := 0; i < 60; i++ {
			if err := a.C.Meta.InsertAgentAudit(a.OrgCtx(s.OrgID), &domain.AgentAuditRow{
				ID: fmt.Sprintf("aud_cf_%02d", i), OrgID: s.OrgID, KeyID: key.ID, OwnerUserID: s.AdminID,
				Timestamp: base.Add(-time.Duration(i) * time.Second), Method: "GET", Route: "GET /api/v1/agent/status",
				Tool: "kissops_status", ProjectID: s.ProjectID, InputJSON: "{}", Status: 200, Privacy: "pseudonymize",
			}); err != nil {
				t.Fatalf("InsertAgentAudit: %v", err)
			}
		}
		first := a.Admin().Get("/settings/agents/activity?key=" + string(key.ID) + "&tool=kissops_status&status=ok&since=24h").MustOK()
		next := first.Attr("#agent-activity-next", "href")
		if next == "" {
			t.Fatalf("no next link on the org-wide page")
		}
		u, err := url.Parse(next)
		if err != nil {
			t.Fatalf("parse next link %q: %v", next, err)
		}
		q := u.Query()
		if q.Get("key") != string(key.ID) || q.Get("tool") != "kissops_status" || q.Get("status") != "ok" {
			t.Errorf("next link %q dropped a filter", next)
		}
		since := q.Get("since")
		sinceT, err := time.Parse(time.RFC3339, since)
		if err != nil {
			t.Fatalf("next link since = %q, want an absolute RFC3339 timestamp, not the relative filter: %v", since, err)
		}
		if d := base.Sub(sinceT); d < 23*time.Hour || d > 25*time.Hour {
			t.Errorf("next link since = %v, want ~24h before %v (got %v)", sinceT, base, d)
		}
		// Fetching the same link again must not move the window: the store
		// re-parses an RFC3339 since verbatim, never relative to a later now.
		second := a.Admin().Get(next).MustOK()
		if got := second.Attr("#agent-activity-next", "href"); got != "" {
			u2, err := url.Parse(got)
			if err != nil {
				t.Fatalf("parse second next link %q: %v", got, err)
			}
			if u2.Query().Get("since") != since {
				t.Errorf("since drifted across pages: %q then %q", since, u2.Query().Get("since"))
			}
		}
	})
}

// TestJourneyAgentAuditRetentionField pins D11's retention: one org value,
// 15 or 30 days, default 30, on the existing retention page.
func TestJourneyAgentAuditRetentionField(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		const selected = `select[name="agent_audit_days"] option[selected]`
		page := a.Admin().Get("/settings/retention").MustOK()
		page.Contains("Agent audit log", "are copies of what agents received and may outlive the source data's retention")
		if v := page.Attr(selected, "value"); v != "30" {
			t.Errorf("default agent audit retention = %q, want 30", v)
		}
		a.Admin().PostForm("/settings/retention", url.Values{"agent_audit_days": {"15"}}).MustRedirect()
		if v := a.Admin().Get("/settings/retention").MustOK().Attr(selected, "value"); v != "15" {
			t.Errorf("after saving 15 the page shows %q", v)
		}
		pol, err := a.C.Meta.GetRetentionPolicy(a.OrgCtx(s.OrgID), s.OrgID)
		if err != nil || pol.AgentAuditDays != 15 {
			t.Fatalf("stored policy = %+v, %v; want agent_audit_days 15", pol, err)
		}
		// Saving agent_audit_days alone must not disturb the other retention
		// fields: they are absent from this form and Save leaves an absent
		// field as it was.
		def := domain.DefaultSelfHosted(s.OrgID, time.Now())
		if pol.ErrorsDays != def.ErrorsDays || pol.AppLogDays != def.AppLogDays {
			t.Errorf("saving agent_audit_days changed other fields: errors_days=%d (want %d) app_log_days=%d (want %d)",
				pol.ErrorsDays, def.ErrorsDays, pol.AppLogDays, def.AppLogDays)
		}
		a.Admin().PostForm("/settings/retention", url.Values{"agent_audit_days": {"7"}}).MustStatus(http.StatusBadRequest)
	})
}

// TestJourneyMemberRemovalListsAgentKeys pins §6: the remove confirmation
// names the agent keys removal revokes, so an admin can re-create a CI key
// under their own name first.
func TestJourneyMemberRemovalListsAgentKeys(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		leaverID := a.CreateUser("leaver@example.com", "leaver-pass-12345", domain.RoleResponder)
		staysID := a.CreateUser("stays@example.com", "stays-pass-123456", domain.RoleResponder)
		grant := agentGrant(domain.AgentAccessRead, domain.AgentPrivacyPseudonymize, []domain.ProjectID{s.ProjectID}, domain.SignalErrors)
		a.MintAgentKey(s.OrgID, leaverID, "ci-shop", grant)
		a.MintAgentKey(s.OrgID, leaverID, "laptop", grant)
		retired := a.MintAgentKey(s.OrgID, leaverID, "retired-key", grant)
		if err := a.C.Meta.RevokeAgentKey(a.OrgCtx(s.OrgID), s.OrgID, retired.ID, leaverID, domain.AgentRevokeManual, time.Now()); err != nil {
			t.Fatalf("RevokeAgentKey: %v", err)
		}
		if _, err := a.MintAgentKeyErr(s.OrgID, leaverID, "expired-key", grant, time.Now().Add(-time.Minute)); err != nil {
			t.Fatalf("MintAgentKeyErr expired-key: %v", err)
		}
		// Another member's own active key must never be named in the
		// leaver's confirmation.
		a.MintAgentKey(s.OrgID, staysID, "stays-key", grant)

		// Scope the check to the leaver's own remove form: stays@example.com
		// has its own confirmation naming stays-key, which is correct and
		// must not be mistaken for a leak into the leaver's confirmation.
		confirm := a.Admin().Get("/members").MustOK().Attr(`form[action="/members/`+string(leaverID)+`/remove"]`, "onsubmit")
		for _, want := range []string{"Remove leaver@example.com?", "This revokes 2 agent keys: ", "ci-shop", "laptop"} {
			if !strings.Contains(confirm, want) {
				t.Errorf("remove confirm = %q, want to contain %q", confirm, want)
			}
		}
		for _, notWant := range []string{"retired-key", "expired-key", "stays-key"} {
			if strings.Contains(confirm, notWant) {
				t.Errorf("remove confirm = %q, must not contain %q (expired, revoked and other members' keys are excluded)", confirm, notWant)
			}
		}

		a.Admin().PostForm("/members/"+string(leaverID)+"/remove", nil).MustRedirect()
		keys, err := a.C.Meta.ListAgentKeys(a.OrgCtx(s.OrgID), s.OrgID, leaverID)
		if err != nil || len(keys) != 4 {
			t.Fatalf("leaver's keys = %d, %v; want 4", len(keys), err)
		}
		for _, k := range keys {
			if k.RevokedAt == nil {
				t.Errorf("key %s survived its owner's removal", k.Name)
			}
		}
	})
}

// TestJourneyAgentsCreatedPageUsesConfiguredBaseURL pins that the token
// page's snippets (the "claude mcp add" line, the mcpServers JSON, and the
// KISSOPS_HOST=... env line) use the operator's configured BASE_URL, not the
// Host header of the request that created the key — apptest's own requests
// carry Host: example.com (httptest.NewRequest's default), which must not
// leak into a snippet an agent will actually use.
func TestJourneyAgentsCreatedPageUsesConfiguredBaseURL(t *testing.T) {
	a := apptest.New(t, apptest.WithConfig(func(c *app.Config) { c.BaseURL = "https://mcp.kissops.example" }))
	s := a.Seed()
	owner := a.Admin()

	created := owner.PostForm("/settings/agents", agentsForm("owner-laptop", s.ProjectID, nil)).MustOK()
	created.Contains(
		"-e KISSOPS_HOST=https://mcp.kissops.example -e KISSOPS_AGENT_TOKEN=",
		htmlText(`"KISSOPS_HOST": "https://mcp.kissops.example"`),
		"KISSOPS_HOST=https://mcp.kissops.example",
	).NotContains("example.com/", "http://example.com", "KISSOPS_HOST=http://example.com")
}
