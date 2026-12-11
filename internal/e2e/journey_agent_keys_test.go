// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// agentKeysCreated is the body of POST /api/v1/agent-keys.
type agentKeysCreated struct {
	AgentKey struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Owner    string   `json:"owner"`
		Projects []string `json:"projects"`
		Access   string   `json:"access"`
		Privacy  string   `json:"privacy"`
		Status   string   `json:"status"`
	} `json:"agent_key"`
	Token string `json:"token"`
}

// agentKeysList returns the sorted key names GET /api/v1/agent-keys shows
// sess, and the raw body.
func agentKeysList(t *testing.T, sess *apptest.Session) ([]string, string) {
	t.Helper()
	resp := sess.Get("/api/v1/agent-keys").MustOK()
	var out struct {
		AgentKeys []struct {
			Name string `json:"name"`
		} `json:"agent_keys"`
	}
	resp.JSON(&out)
	names := []string{}
	for _, k := range out.AgentKeys {
		names = append(names, k.Name)
	}
	slices.Sort(names)
	return names, resp.Body
}

func agentKeysDelete(sess *apptest.Session, id string) *apptest.Resp {
	return sess.Do(httptest.NewRequest(http.MethodDelete, "/api/v1/agent-keys/"+id, nil))
}

// TestJourneyAgentKeysAPI pins D8 at creation and §6's list and revoke rules
// on the JSON API `kissops-cli agent-key` uses.
func TestJourneyAgentKeysAPI(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		projB, _ := agentSecondProject(t, a, s)
		agentSecondOrg(t, a) // project p_org2 in another org
		viewerID := a.CreateUser("keys-viewer@example.com", "viewer-pass-12345", domain.RoleViewer)
		if err := a.C.Meta.SetMemberProjectScope(a.OrgCtx(s.OrgID), s.OrgID, viewerID, []domain.ProjectID{s.ProjectID}); err != nil {
			t.Fatalf("SetMemberProjectScope: %v", err)
		}
		a.CreateUser("keys-responder@example.com", "responder-pass-12345", domain.RoleResponder)
		viewer := a.Login("keys-viewer@example.com", "viewer-pass-12345")
		responder := a.Login("keys-responder@example.com", "responder-pass-12345")
		owner := a.Admin()

		body := func(name, project string, mut func(map[string]any)) map[string]any {
			b := map[string]any{"name": name, "projects": []string{project}, "signals": []string{domain.SignalErrors}, "days": 30}
			if mut != nil {
				mut(b)
			}
			return b
		}

		// Any member, a viewer restricted to one project included, creates a
		// read key for a project they can see. The token comes back once.
		resp := viewer.PostJSON("/api/v1/agent-keys", body("viewer-ci", s.ProjectSlug, nil)).MustOK()
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("create Cache-Control = %q, want no-store", cc)
		}
		var viewerKey agentKeysCreated
		resp.JSON(&viewerKey)
		if !strings.HasPrefix(viewerKey.Token, "kagt_") || viewerKey.AgentKey.Access != "read" || viewerKey.AgentKey.Privacy != "pseudonymize" ||
			viewerKey.AgentKey.Status != "active" || viewerKey.AgentKey.Owner != "keys-viewer@example.com" ||
			!slices.Equal(viewerKey.AgentKey.Projects, []string{s.ProjectSlug}) {
			t.Fatalf("created = %+v", viewerKey.AgentKey)
		}
		a.Bearer(viewerKey.Token).Get("/api/v1/agent/whoami").MustOK().Contains(`"name":"viewer-ci"`)

		// A project the member cannot see and another org's project are the
		// same unknown project. D8's ceilings and the expiry values hold.
		viewer.PostJSON("/api/v1/agent-keys", body("hidden-id", string(projB), nil)).MustStatus(http.StatusBadRequest).Contains("unknown project")
		viewer.PostJSON("/api/v1/agent-keys", body("hidden-slug", "agent-b", nil)).MustStatus(http.StatusBadRequest).Contains("unknown project")
		owner.PostJSON("/api/v1/agent-keys", body("foreign", "p_org2", nil)).MustStatus(http.StatusBadRequest).Contains("unknown project")
		viewer.PostJSON("/api/v1/agent-keys", body("triage", s.ProjectSlug, func(b map[string]any) { b["access"] = "triage" })).
			MustStatus(http.StatusBadRequest).Contains("triage needs responder or above")
		responder.PostJSON("/api/v1/agent-keys", body("raw", s.ProjectSlug, func(b map[string]any) { b["privacy"] = "raw" })).
			MustStatus(http.StatusBadRequest).Contains("raw needs admin or above")
		viewer.PostJSON("/api/v1/agent-keys", body("odd-expiry", s.ProjectSlug, func(b map[string]any) { b["days"] = 45 })).
			MustStatus(http.StatusBadRequest).Contains("expiry must be 7, 30, 90 or 365 days")
		viewer.PostJSON("/api/v1/agent-keys", body("odd-signal", s.ProjectSlug, func(b map[string]any) { b["signals"] = []string{"logs:tracks"} })).
			MustStatus(http.StatusBadRequest).Contains("unknown signal")

		var responderKey, ownerKey agentKeysCreated
		responder.PostJSON("/api/v1/agent-keys", body("responder-triage", "agent-b", func(b map[string]any) { b["access"] = "triage" })).
			MustOK().JSON(&responderKey)
		owner.PostJSON("/api/v1/agent-keys", body("owner-raw", s.ProjectSlug, func(b map[string]any) {
			b["privacy"] = "raw"
			b["projects"] = []string{s.ProjectSlug, "agent-b"}
		})).MustOK().JSON(&ownerKey)

		// Members list their own keys; owners and admins list every key.
		if names, _ := agentKeysList(t, viewer); !slices.Equal(names, []string{"viewer-ci"}) {
			t.Errorf("viewer lists %v, want only their key", names)
		}
		if names, _ := agentKeysList(t, responder); !slices.Equal(names, []string{"responder-triage"}) {
			t.Errorf("responder lists %v, want only their key", names)
		}
		if names, _ := agentKeysList(t, owner); !slices.Equal(names, []string{"owner-raw", "responder-triage", "viewer-ci"}) {
			t.Errorf("owner lists %v, want every key", names)
		}

		// An API key never manages agent keys, and an agent key does not
		// authenticate here at all.
		kops, err := app.CreateAPIKey(a.OrgCtx(s.OrgID), a.C.Meta, string(s.OrgID), "keys-journey")
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		a.Bearer(kops).Get("/api/v1/agent-keys").MustStatus(http.StatusForbidden)
		a.Bearer(kops).PostJSON("/api/v1/agent-keys", body("successor", s.ProjectSlug, nil)).MustStatus(http.StatusForbidden)
		a.Bearer(ownerKey.Token).Get("/api/v1/agent-keys").MustStatus(http.StatusUnauthorized)

		// Revoke: another member gets 404, like a key that does not exist;
		// the key's owner and an owner or admin get 204.
		agentKeysDelete(responder, viewerKey.AgentKey.ID).MustStatus(http.StatusNotFound)
		agentKeysDelete(viewer, "agk_does_not_exist").MustStatus(http.StatusNotFound)
		agentKeysDelete(viewer, viewerKey.AgentKey.ID).MustStatus(http.StatusNoContent)
		a.Bearer(viewerKey.Token).Get("/api/v1/agent/whoami").MustStatus(http.StatusUnauthorized)
		agentKeysDelete(owner, responderKey.AgentKey.ID).MustStatus(http.StatusNoContent)
		k, err := a.C.Meta.GetAgentKey(a.OrgCtx(s.OrgID), s.OrgID, domain.AgentKeyID(responderKey.AgentKey.ID))
		if err != nil || k.RevokedAt == nil || k.RevokedBy == nil || *k.RevokedBy != s.AdminID || k.RevokeReason != domain.AgentRevokeManual {
			t.Fatalf("key revoked by the owner = %+v, %v", k, err)
		}
		// A revoked key stays listed, marked, so its activity stays reachable.
		if _, raw := agentKeysList(t, responder); !strings.Contains(raw, `"status":"revoked"`) {
			t.Errorf("the revoked key is not listed as revoked: %s", raw)
		}
	})
}
