// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type fakeMeAuthStore struct {
	orgs map[domain.UserID][]domain.OrgMembership
}

func (f *fakeMeAuthStore) GetUserByEmail(context.Context, string) (*domain.User, error) {
	return nil, domain.ErrNotFound
}
func (f *fakeMeAuthStore) CreateSession(context.Context, *domain.Session) error { return nil }
func (f *fakeMeAuthStore) RevokeSession(context.Context, string) error          { return nil }
func (f *fakeMeAuthStore) ListOrgsForUser(_ context.Context, id domain.UserID) ([]domain.OrgMembership, error) {
	return f.orgs[id], nil
}

// TestMeListsOrgs pins O14's JSON shape.
func TestMeListsOrgs(t *testing.T) {
	d := &AuthAPIDeps{Meta: &fakeMeAuthStore{orgs: map[domain.UserID][]domain.OrgMembership{
		"u_1": {
			{OrgID: "org_a", Name: "Alpha", Role: domain.RoleOwner},
			{OrgID: "org_b", Name: "Bravo", Role: domain.RoleViewer},
		},
	}}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	ctx := auth.WithUserForTest(req.Context(), "u_1")
	ctx = auth.WithActiveOrgForTest(ctx, "org_a")
	rec := httptest.NewRecorder()
	d.Me(rec, req.WithContext(ctx))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got struct {
		UserID      string `json:"user_id"`
		ActiveOrg   string `json:"active_org"`
		ActiveOrgID string `json:"active_org_id"`
		Orgs        []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Role string `json:"role"`
		} `json:"orgs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v; body: %s", err, rec.Body.String())
	}
	if got.UserID != "u_1" || got.ActiveOrg != "org_a" || got.ActiveOrgID != "org_a" {
		t.Fatalf("got = %+v", got)
	}
	if len(got.Orgs) != 2 || got.Orgs[0].ID != "org_a" || got.Orgs[0].Name != "Alpha" || got.Orgs[0].Role != domain.RoleOwner {
		t.Fatalf("orgs = %+v", got.Orgs)
	}
}

type fakeProjMeta struct {
	projects    map[domain.ProjectID]domain.Project
	tokens      []domain.IngestToken
	routingKeys []domain.RoutingKey
	policies    []domain.EscalationPolicy

	// updateProjectPolicyCalls records every UpdateProjectPolicy invocation so
	// tests can assert it was (or was not) called, independent of the effect
	// on f.projects.
	updateProjectPolicyCalls []updateProjectPolicyCall
}

type updateProjectPolicyCall struct {
	orgID     domain.OrgID
	projectID domain.ProjectID
	policyID  *domain.EscalationPolicyID
}

func newFakeProjMeta() *fakeProjMeta {
	return &fakeProjMeta{projects: map[domain.ProjectID]domain.Project{}}
}

func (f *fakeProjMeta) CreateProject(ctx context.Context, p *domain.Project) error {
	f.projects[p.ID] = *p
	return nil
}
func (f *fakeProjMeta) GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error) {
	p, ok := f.projects[id]
	if !ok || p.OrgID != orgID {
		return nil, domain.ErrNotFound
	}
	return &p, nil
}
func (f *fakeProjMeta) ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error) {
	var out []domain.Project
	for _, p := range f.projects {
		if p.OrgID == orgID {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *fakeProjMeta) CreateIngestToken(ctx context.Context, t *domain.IngestToken) error {
	f.tokens = append(f.tokens, *t)
	return nil
}
func (f *fakeProjMeta) ListIngestTokens(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.IngestToken, error) {
	var out []domain.IngestToken
	for _, t := range f.tokens {
		if t.OrgID == orgID && t.ProjectID == projectID {
			out = append(out, t)
		}
	}
	return out, nil
}
func (f *fakeProjMeta) RevokeIngestToken(ctx context.Context, _ domain.OrgID, id domain.IngestTokenID) error {
	for i := range f.tokens {
		if f.tokens[i].ID == id && f.tokens[i].RevokedAt == nil {
			now := time.Now().UTC()
			f.tokens[i].RevokedAt = &now
		}
	}
	return nil
}
func (f *fakeProjMeta) CreateRoutingKey(ctx context.Context, k *domain.RoutingKey) error {
	f.routingKeys = append(f.routingKeys, *k)
	return nil
}
func (f *fakeProjMeta) ListRoutingKeys(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.RoutingKey, error) {
	var out []domain.RoutingKey
	for _, k := range f.routingKeys {
		if k.OrgID == orgID && k.ProjectID == projectID {
			out = append(out, k)
		}
	}
	return out, nil
}
func (f *fakeProjMeta) RevokeRoutingKey(ctx context.Context, orgID domain.OrgID, id domain.RoutingKeyID, at time.Time) error {
	for i := range f.routingKeys {
		if f.routingKeys[i].ID == id && f.routingKeys[i].OrgID == orgID && f.routingKeys[i].RevokedAt == nil {
			f.routingKeys[i].RevokedAt = &at
		}
	}
	return nil
}
func (f *fakeProjMeta) ListEscalationPolicies(_ context.Context, orgID domain.OrgID) ([]domain.EscalationPolicy, error) {
	var out []domain.EscalationPolicy
	for _, p := range f.policies {
		if p.OrgID == orgID {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *fakeProjMeta) UpdateProjectPolicy(_ context.Context, orgID domain.OrgID, id domain.ProjectID, policyID *domain.EscalationPolicyID) error {
	f.updateProjectPolicyCalls = append(f.updateProjectPolicyCalls, updateProjectPolicyCall{orgID: orgID, projectID: id, policyID: policyID})
	p, ok := f.projects[id]
	if !ok || p.OrgID != orgID {
		return domain.ErrNotFound
	}
	p.PolicyID = policyID
	f.projects[id] = p
	return nil
}
func (f *fakeProjMeta) UpdateRoutingKeyPolicy(_ context.Context, _ domain.OrgID, _ domain.RoutingKeyID, _ *domain.EscalationPolicyID) error {
	return nil
}
func (f *fakeProjMeta) UpdateIngestTokenOrigins(_ context.Context, _ domain.OrgID, id domain.IngestTokenID, origins string) error {
	for i := range f.tokens {
		if f.tokens[i].ID == id {
			f.tokens[i].AllowedOrigins = origins
		}
	}
	return nil
}

// authedCtx builds a normal authenticated request context: a user with an
// owner membership in the active org. Owner, not viewer, because most of
// these tests exercise project/token/routing-key management endpoints that
// only an org manager may use; canSeeSecrets (secrets.go) relies on the
// membership being present, not just the user/org pair.
func authedCtx(ctx context.Context) context.Context {
	ctx = auth.WithUserForTest(ctx, "u_1")
	ctx = auth.WithActiveOrgForTest(ctx, "org_1")
	return auth.WithMembershipsForTest(ctx, []domain.Membership{
		{OrgID: "org_1", UserID: "u_1", Role: domain.RoleOwner, Source: "manual"},
	})
}

func TestAPI_CreateProject_HappyPath(t *testing.T) {
	api := NewProjectsAPI(newFakeProjMeta())
	body := bytes.NewBufferString(`{"name":"Acme","slug":"acme"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects", body).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.CreateProject(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Project projectJSON `json:"project"`
		Token   tokenJSON   `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Project.Name != "Acme" || resp.Project.Slug != "acme" || resp.Project.OrgID != "org_1" {
		t.Fatalf("project: %+v", resp.Project)
	}
	if resp.Token.Token == "" || resp.Token.ProjectID != resp.Project.ID {
		t.Fatalf("token: %+v", resp.Token)
	}
}

func TestAPI_CreateProject_AutoSlug(t *testing.T) {
	api := NewProjectsAPI(newFakeProjMeta())
	body := bytes.NewBufferString(`{"name":"Acme Web App"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects", body).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.CreateProject(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d", rec.Code)
	}
	var resp struct {
		Project projectJSON `json:"project"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Project.Slug != "acme-web-app" {
		t.Fatalf("slug: %q", resp.Project.Slug)
	}
}

func TestAPI_CreateProject_MissingName(t *testing.T) {
	api := NewProjectsAPI(newFakeProjMeta())
	body := bytes.NewBufferString(`{}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects", body).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.CreateProject(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d", rec.Code)
	}
}

func TestAPI_ListProjects(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	meta.projects["p_2"] = domain.Project{ID: "p_2", OrgID: "org_1", Slug: "b", Name: "B"}
	meta.projects["p_3"] = domain.Project{ID: "p_3", OrgID: "org_2", Slug: "x", Name: "X"} // other org
	api := NewProjectsAPI(meta)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.ListProjects(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var resp struct {
		Projects []projectJSON `json:"projects"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if len(resp.Projects) != 2 {
		t.Fatalf("want 2 projects (tenant-isolated), got %d: %+v", len(resp.Projects), resp.Projects)
	}
}

func TestAPI_RotateToken_RevokesOldCreatesNew(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	meta.tokens = []domain.IngestToken{{
		ID: "tok_old", OrgID: "org_1", ProjectID: "p_1", Token: "old_secret", CreatedAt: time.Now(),
	}}
	api := NewProjectsAPI(meta)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p_1/tokens/rotate", nil).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "p_1")
	rec := httptest.NewRecorder()
	api.RotateToken(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	// Old token must be revoked, new active token present.
	var active, revoked int
	for _, t := range meta.tokens {
		if t.RevokedAt == nil {
			active++
		} else {
			revoked++
		}
	}
	if active != 1 || revoked != 1 {
		t.Fatalf("want 1 active + 1 revoked, got active=%d revoked=%d", active, revoked)
	}
}

func TestAPI_GetProject_IncludesDSN(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", DSNID: 42, Slug: "a", Name: "A"}
	meta.tokens = []domain.IngestToken{{
		ID: "tok_1", OrgID: "org_1", ProjectID: "p_1", Token: "secret_xyz", CreatedAt: time.Now(),
	}}
	api := NewProjectsAPI(meta)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/p_1", nil).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "p_1")
	req.Host = "ops.example.com"
	rec := httptest.NewRecorder()
	api.GetProject(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var resp struct {
		DSN     string      `json:"dsn"`
		Project projectJSON `json:"project"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	want := "http://secret_xyz@ops.example.com/42"
	if resp.DSN != want {
		t.Fatalf("dsn: want %q got %q", want, resp.DSN)
	}
	if resp.Project.DSNID != 42 {
		t.Fatalf("dsn_id: want 42 got %d", resp.Project.DSNID)
	}
}

func TestAPI_Unauthed_ReturnsForbiddenForListProjects(t *testing.T) {
	// No authedCtx — request has no user or active org in context.
	api := NewProjectsAPI(newFakeProjMeta())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil)
	rec := httptest.NewRecorder()
	api.ListProjects(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status: want 403, got %d", rec.Code)
	}
}

func TestAPI_RoutingKeys_CreateThenList(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	api := NewProjectsAPI(meta)

	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p_1/routing-keys", bytes.NewBufferString(`{"name":"prod"}`)).WithContext(authedCtx(context.Background()))
	createReq.SetPathValue("id", "p_1")
	createRec := httptest.NewRecorder()
	api.CreateRoutingKey(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status: want 201, got %d: %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		RoutingKey routingKeyJSON `json:"routing_key"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created.RoutingKey.Name != "prod" || created.RoutingKey.Token == "" || created.RoutingKey.ProjectID != "p_1" {
		t.Fatalf("routing key: %+v", created.RoutingKey)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/projects/p_1/routing-keys", nil).WithContext(authedCtx(context.Background()))
	listReq.SetPathValue("id", "p_1")
	listRec := httptest.NewRecorder()
	api.ListRoutingKeys(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list status: want 200, got %d: %s", listRec.Code, listRec.Body.String())
	}
	var list struct {
		RoutingKeys []routingKeyJSON `json:"routing_keys"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.RoutingKeys) != 1 || list.RoutingKeys[0].ID != created.RoutingKey.ID {
		t.Fatalf("list: %+v", list.RoutingKeys)
	}
}

func TestAPI_CreateRoutingKey_NameRequired(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	api := NewProjectsAPI(meta)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/p_1/routing-keys", bytes.NewBufferString(`{"name":"   "}`)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "p_1")
	rec := httptest.NewRecorder()
	api.CreateRoutingKey(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(meta.routingKeys) != 0 {
		t.Fatalf("no routing key should have been created, got %d", len(meta.routingKeys))
	}
}

func TestAPI_RevokeRoutingKey_ListShowsRevokedAt(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	meta.routingKeys = []domain.RoutingKey{{
		ID: "rk_1", OrgID: "org_1", ProjectID: "p_1", Name: "prod", Token: "rk_tok", CreatedAt: time.Now(),
	}}
	api := NewProjectsAPI(meta)

	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/p_1/routing-keys/rk_1", nil).WithContext(authedCtx(context.Background()))
	delReq.SetPathValue("id", "p_1")
	delReq.SetPathValue("rkid", "rk_1")
	delRec := httptest.NewRecorder()
	api.RevokeRoutingKey(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("revoke status: want 204, got %d: %s", delRec.Code, delRec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/projects/p_1/routing-keys", nil).WithContext(authedCtx(context.Background()))
	listReq.SetPathValue("id", "p_1")
	listRec := httptest.NewRecorder()
	api.ListRoutingKeys(listRec, listReq)
	var list struct {
		RoutingKeys []routingKeyJSON `json:"routing_keys"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.RoutingKeys) != 1 || list.RoutingKeys[0].RevokedAt == nil {
		t.Fatalf("want the revoked key listed with revoked_at set: %+v", list.RoutingKeys)
	}

	// Revoking an already-revoked key is idempotent, not an error.
	againRec := httptest.NewRecorder()
	api.RevokeRoutingKey(againRec, delReq)
	if againRec.Code != http.StatusNoContent {
		t.Fatalf("re-revoke status: want 204, got %d", againRec.Code)
	}
}

func TestAPI_RevokeRoutingKey_OtherProjectKey404(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	meta.projects["p_2"] = domain.Project{ID: "p_2", OrgID: "org_1", Slug: "b", Name: "B"}
	meta.routingKeys = []domain.RoutingKey{{
		ID: "rk_1", OrgID: "org_1", ProjectID: "p_2", Name: "prod", Token: "rk_tok", CreatedAt: time.Now(),
	}}
	api := NewProjectsAPI(meta)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/p_1/routing-keys/rk_1", nil).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "p_1")
	req.SetPathValue("rkid", "rk_1")
	rec := httptest.NewRecorder()
	api.RevokeRoutingKey(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404, got %d: %s", rec.Code, rec.Body.String())
	}
	// The key must not have been revoked despite the store only checking org.
	if meta.routingKeys[0].RevokedAt != nil {
		t.Fatalf("key from a different project must not be revoked")
	}
}

func TestAPI_SetPolicy_SetsAndClears(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	meta.policies = []domain.EscalationPolicy{{ID: "ep_1", OrgID: "org_1", Name: "Default"}}
	api := NewProjectsAPI(meta)

	setReq := httptest.NewRequest(http.MethodPut, "/api/v1/projects/p_1/policy", bytes.NewBufferString(`{"policy_id":"ep_1"}`)).WithContext(authedCtx(context.Background()))
	setReq.SetPathValue("id", "p_1")
	setRec := httptest.NewRecorder()
	api.SetPolicy(setRec, setReq)
	if setRec.Code != http.StatusOK {
		t.Fatalf("set status: want 200, got %d: %s", setRec.Code, setRec.Body.String())
	}
	var setResp struct {
		Project projectJSON `json:"project"`
	}
	if err := json.Unmarshal(setRec.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("decode set: %v", err)
	}
	if setResp.Project.PolicyID == nil || *setResp.Project.PolicyID != "ep_1" {
		t.Fatalf("want policy_id ep_1, got %+v", setResp.Project.PolicyID)
	}

	clearReq := httptest.NewRequest(http.MethodPut, "/api/v1/projects/p_1/policy", bytes.NewBufferString(`{"policy_id":null}`)).WithContext(authedCtx(context.Background()))
	clearReq.SetPathValue("id", "p_1")
	clearRec := httptest.NewRecorder()
	api.SetPolicy(clearRec, clearReq)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("clear status: want 200, got %d: %s", clearRec.Code, clearRec.Body.String())
	}
	// Not omitempty: the field must be present and explicitly null, not just
	// absent from the body.
	if !strings.Contains(clearRec.Body.String(), `"policy_id":null`) {
		t.Fatalf("want raw body to contain an explicit null policy_id, got %s", clearRec.Body.String())
	}
	var clearResp struct {
		Project projectJSON `json:"project"`
	}
	if err := json.Unmarshal(clearRec.Body.Bytes(), &clearResp); err != nil {
		t.Fatalf("decode clear: %v", err)
	}
	if clearResp.Project.PolicyID != nil {
		t.Fatalf("want policy_id cleared, got %v", *clearResp.Project.PolicyID)
	}

	if len(meta.updateProjectPolicyCalls) != 2 {
		t.Fatalf("want 2 UpdateProjectPolicy calls, got %d", len(meta.updateProjectPolicyCalls))
	}
}

func TestAPI_SetPolicy_UnknownPolicy400(t *testing.T) {
	meta := newFakeProjMeta()
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	api := NewProjectsAPI(meta)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/projects/p_1/policy", bytes.NewBufferString(`{"policy_id":"ep_missing"}`)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "p_1")
	rec := httptest.NewRecorder()
	api.SetPolicy(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(meta.updateProjectPolicyCalls) != 0 {
		t.Fatalf("UpdateProjectPolicy must not be called for an unknown policy, got %d calls", len(meta.updateProjectPolicyCalls))
	}
}

func TestAPI_ListProjects_IncludesPolicyID(t *testing.T) {
	meta := newFakeProjMeta()
	pol := domain.EscalationPolicyID("ep_1")
	meta.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A", PolicyID: &pol}
	meta.projects["p_2"] = domain.Project{ID: "p_2", OrgID: "org_1", Slug: "b", Name: "B"}
	api := NewProjectsAPI(meta)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects", nil).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.ListProjects(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	// Not omitempty: the unset project's key must be present with an explicit
	// null, not silently dropped from the body.
	if !strings.Contains(rec.Body.String(), `"policy_id":null`) {
		t.Fatalf("want raw body to contain an explicit null policy_id, got %s", rec.Body.String())
	}
	var resp struct {
		Projects []projectJSON `json:"projects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	byID := map[string]projectJSON{}
	for _, p := range resp.Projects {
		byID[p.ID] = p
	}
	if byID["p_1"].PolicyID == nil || *byID["p_1"].PolicyID != "ep_1" {
		t.Fatalf("p_1 policy_id: %+v", byID["p_1"])
	}
	if byID["p_2"].PolicyID != nil {
		t.Fatalf("p_2 policy_id should be nil, got %+v", byID["p_2"])
	}
}
