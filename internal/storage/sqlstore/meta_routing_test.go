// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// ---------------------------------------------------------------------------
// ResolvePolicyForOpen tests
// ---------------------------------------------------------------------------

func TestResolvePolicy_RoutingKeyWins(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	// Create two policies: the org default + a per-key policy.
	mustPolicy(t, ctx, m, "o1", "ep_default", "default", true)
	mustPolicy(t, ctx, m, "o1", "ep_key", "pager-staging", false)

	// Create a project with its own policy.
	mustPolicy(t, ctx, m, "o1", "ep_project", "pager-prod", false)
	// We don't actually need a real project row for the resolve; the column
	// lookup only needs org_id + id. Insert a minimal row.
	mustProjectRow(t, ctx, m, "o1", "p1")
	if err := m.UpdateProjectPolicy(ctx, "o1", "p1", policyPtr("ep_project")); err != nil {
		t.Fatal(err)
	}

	// Create a routing key with a policy set.
	mustRoutingKey(t, ctx, m, "o1", "p1", "rk1")
	if err := m.UpdateRoutingKeyPolicy(ctx, "o1", "rk1", policyPtr("ep_key")); err != nil {
		t.Fatal(err)
	}

	// Resolution: routing key wins even though project and org default exist.
	rkID := domain.RoutingKeyID("rk1")
	got, err := m.ResolvePolicyForOpen(ctx, "o1", "p1", &rkID)
	if err != nil {
		t.Fatalf("ResolvePolicyForOpen: %v", err)
	}
	if got != "ep_key" {
		t.Errorf("expected ep_key, got %s", got)
	}
}

func TestResolvePolicy_FallsThroughToProject(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	mustPolicy(t, ctx, m, "o1", "ep_default", "default", true)
	mustPolicy(t, ctx, m, "o1", "ep_project", "pager-prod", false)

	mustProjectRow(t, ctx, m, "o1", "p1")
	if err := m.UpdateProjectPolicy(ctx, "o1", "p1", policyPtr("ep_project")); err != nil {
		t.Fatal(err)
	}

	// Routing key exists but has NO policy set.
	mustRoutingKey(t, ctx, m, "o1", "p1", "rk1")

	rkID := domain.RoutingKeyID("rk1")
	got, err := m.ResolvePolicyForOpen(ctx, "o1", "p1", &rkID)
	if err != nil {
		t.Fatalf("ResolvePolicyForOpen: %v", err)
	}
	if got != "ep_project" {
		t.Errorf("expected ep_project, got %s", got)
	}
}

func TestResolvePolicy_FallsThroughToDefault(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	mustPolicy(t, ctx, m, "o1", "ep_default", "default", true)

	// Project and routing key both exist but neither has a policy.
	mustProjectRow(t, ctx, m, "o1", "p1")
	mustRoutingKey(t, ctx, m, "o1", "p1", "rk1")

	rkID := domain.RoutingKeyID("rk1")
	got, err := m.ResolvePolicyForOpen(ctx, "o1", "p1", &rkID)
	if err != nil {
		t.Fatalf("ResolvePolicyForOpen: %v", err)
	}
	if got != "ep_default" {
		t.Errorf("expected ep_default, got %s", got)
	}
}

func TestResolvePolicy_NoRoutingKey(t *testing.T) {
	// Internal trigger: routingKeyID = nil. Should walk project → org default.
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	mustPolicy(t, ctx, m, "o1", "ep_default", "default", true)
	mustPolicy(t, ctx, m, "o1", "ep_project", "pager-prod", false)

	mustProjectRow(t, ctx, m, "o1", "p1")
	if err := m.UpdateProjectPolicy(ctx, "o1", "p1", policyPtr("ep_project")); err != nil {
		t.Fatal(err)
	}

	// nil routingKeyID → skip step 1.
	got, err := m.ResolvePolicyForOpen(ctx, "o1", "p1", nil)
	if err != nil {
		t.Fatalf("ResolvePolicyForOpen: %v", err)
	}
	if got != "ep_project" {
		t.Errorf("expected ep_project, got %s", got)
	}
}

func TestResolvePolicy_NoProjectAndNoRoutingKey_UsesDefault(t *testing.T) {
	// Internal trigger with no project policy: falls all the way to org default.
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	mustPolicy(t, ctx, m, "o1", "ep_default", "default", true)

	mustProjectRow(t, ctx, m, "o1", "p1")
	// No policy set on project.

	got, err := m.ResolvePolicyForOpen(ctx, "o1", "p1", nil)
	if err != nil {
		t.Fatalf("ResolvePolicyForOpen: %v", err)
	}
	if got != "ep_default" {
		t.Errorf("expected ep_default, got %s", got)
	}
}

// ---------------------------------------------------------------------------
// UpdateProjectPolicy tests
// ---------------------------------------------------------------------------

func TestUpdateProjectPolicy(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	mustPolicy(t, ctx, m, "o1", "ep_1", "default", true)
	mustPolicy(t, ctx, m, "o1", "ep_2", "staging", false)
	mustProjectRow(t, ctx, m, "o1", "p1")

	// Set policy.
	if err := m.UpdateProjectPolicy(ctx, "o1", "p1", policyPtr("ep_2")); err != nil {
		t.Fatal(err)
	}
	p, err := m.GetProject(ctx, "o1", "p1")
	if err != nil {
		t.Fatal(err)
	}
	if p.PolicyID == nil || *p.PolicyID != "ep_2" {
		t.Errorf("expected PolicyID=ep_2, got %v", p.PolicyID)
	}

	// Clear policy (nil → use org default).
	if err := m.UpdateProjectPolicy(ctx, "o1", "p1", nil); err != nil {
		t.Fatal(err)
	}
	p, err = m.GetProject(ctx, "o1", "p1")
	if err != nil {
		t.Fatal(err)
	}
	if p.PolicyID != nil {
		t.Errorf("expected PolicyID=nil after clear, got %v", *p.PolicyID)
	}
}

func TestUpdateProjectPolicy_CrossOrgIsolation(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")
	mustOrgForRouting(t, ctx, m, "o2")

	mustPolicy(t, ctx, m, "o1", "ep_1", "default", true)
	mustPolicy(t, ctx, m, "o2", "ep_2", "default", true)
	mustProjectRow(t, ctx, m, "o1", "p_org1")
	mustProjectRow(t, ctx, m, "o2", "p_org2")

	// Set org1's project policy.
	if err := m.UpdateProjectPolicy(ctx, "o1", "p_org1", policyPtr("ep_1")); err != nil {
		t.Fatal(err)
	}

	// Org2's project should be unaffected.
	p2, err := m.GetProject(ctx, "o2", "p_org2")
	if err != nil {
		t.Fatal(err)
	}
	if p2.PolicyID != nil {
		t.Errorf("cross-org leak: org2 project policy was set to %v", *p2.PolicyID)
	}

	// Cross-org update (wrong orgID for project) should be silently ignored
	// (0 rows affected, but no error).
	if err := m.UpdateProjectPolicy(ctx, "o2", "p_org1", policyPtr("ep_2")); err != nil {
		t.Fatal(err)
	}
	p1, err := m.GetProject(ctx, "o1", "p_org1")
	if err != nil {
		t.Fatal(err)
	}
	if p1.PolicyID == nil || *p1.PolicyID != "ep_1" {
		t.Errorf("cross-org update altered org1 project: %v", p1.PolicyID)
	}
}

// ---------------------------------------------------------------------------
// UpdateRoutingKeyPolicy tests
// ---------------------------------------------------------------------------

func TestUpdateRoutingKeyPolicy(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")

	mustPolicy(t, ctx, m, "o1", "ep_1", "default", true)
	mustPolicy(t, ctx, m, "o1", "ep_staging", "staging", false)
	mustProjectRow(t, ctx, m, "o1", "p1")
	mustRoutingKey(t, ctx, m, "o1", "p1", "rk1")

	// Set policy.
	if err := m.UpdateRoutingKeyPolicy(ctx, "o1", "rk1", policyPtr("ep_staging")); err != nil {
		t.Fatal(err)
	}
	rk, err := m.LookupRoutingKey(ctx, "rk1_token")
	if err != nil {
		t.Fatal(err)
	}
	if rk.PolicyID == nil || *rk.PolicyID != "ep_staging" {
		t.Errorf("expected PolicyID=ep_staging, got %v", rk.PolicyID)
	}

	// Clear.
	if err := m.UpdateRoutingKeyPolicy(ctx, "o1", "rk1", nil); err != nil {
		t.Fatal(err)
	}
	rk, err = m.LookupRoutingKey(ctx, "rk1_token")
	if err != nil {
		t.Fatal(err)
	}
	if rk.PolicyID != nil {
		t.Errorf("expected PolicyID=nil after clear, got %v", *rk.PolicyID)
	}
}

// ---------------------------------------------------------------------------
// TestOpenAlert_StoresPolicyID
// ---------------------------------------------------------------------------

func TestOpenAlert_StoresPolicyID(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustOrgForRouting(t, ctx, m, "o1")
	mustPolicy(t, ctx, m, "o1", "ep_prod", "production", true)

	now := time.Now().UTC()
	a := &domain.Alert{
		ID: "al_pid", OrgID: "o1", Source: domain.AlertSourceIngest,
		Severity: domain.SeverityError, Title: "policy stored",
		DedupKey: "pid-1", OpenedAt: now, LastFiredAt: now,
		PolicyID: "ep_prod",
	}
	res, err := m.OpenAlert(ctx, a)
	if err != nil {
		t.Fatalf("OpenAlert: %v", err)
	}
	if res.Alert.PolicyID != "ep_prod" {
		t.Errorf("PolicyID=%q want ep_prod", res.Alert.PolicyID)
	}

	// Read back via GetAlert.
	got, err := m.GetAlert(ctx, "o1", "al_pid")
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}
	if got.PolicyID != "ep_prod" {
		t.Errorf("read-back PolicyID=%q want ep_prod", got.PolicyID)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// mustOrgForRouting creates an org row with the given ID. Uses a separate
// "routing_test" suffix on the name to avoid conflicts with mustOrg (which
// always uses org_1 / "Test").
func mustOrgForRouting(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID) {
	t.Helper()
	if err := m.CreateOrg(ctx, &domain.Org{
		ID:        orgID,
		Name:      "Org " + string(orgID),
		Plan:      "self_hosted",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("mustOrgForRouting %s: %v", orgID, err)
	}
}

func mustPolicy(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID, id domain.EscalationPolicyID, name string, isDefault bool) {
	t.Helper()
	if err := m.UpsertEscalationPolicy(ctx, &domain.EscalationPolicy{
		ID:        id,
		OrgID:     orgID,
		Name:      name,
		IsDefault: isDefault,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("mustPolicy: %v", err)
	}
}

// mustProjectRow inserts a minimal projects row (org must already exist).
func mustProjectRow(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID, id domain.ProjectID) {
	t.Helper()
	if err := m.CreateProject(ctx, &domain.Project{
		ID:        id,
		OrgID:     orgID,
		Slug:      string(id),
		Name:      string(id),
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("mustProjectRow %s: %v", id, err)
	}
}

// mustRoutingKey inserts a routing key with token = id+"_token".
func mustRoutingKey(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID, projectID domain.ProjectID, id domain.RoutingKeyID) {
	t.Helper()
	if err := m.CreateRoutingKey(ctx, &domain.RoutingKey{
		ID:        id,
		OrgID:     orgID,
		ProjectID: projectID,
		Name:      string(id),
		Token:     string(id) + "_token",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("mustRoutingKey %s: %v", id, err)
	}
}

func policyPtr(id domain.EscalationPolicyID) *domain.EscalationPolicyID {
	return &id
}
