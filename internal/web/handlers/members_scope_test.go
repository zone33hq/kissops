// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type fakeScopeMeta struct {
	memberships []domain.Membership
	projects    []domain.Project
	policies    map[domain.EscalationPolicyID]*domain.EscalationPolicy
	defaultPol  *domain.EscalationPolicy
	rotations   []domain.Rotation
	saved       map[domain.UserID][]domain.ProjectID
}

func (f *fakeScopeMeta) ListMembershipsForOrg(context.Context, domain.OrgID) ([]domain.Membership, error) {
	return f.memberships, nil
}
func (f *fakeScopeMeta) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return f.projects, nil
}
func (f *fakeScopeMeta) GetMemberProjectScope(context.Context, domain.OrgID, domain.UserID) ([]domain.ProjectID, error) {
	return nil, nil
}
func (f *fakeScopeMeta) SetMemberProjectScope(_ context.Context, _ domain.OrgID, uid domain.UserID, ids []domain.ProjectID) error {
	if f.saved == nil {
		f.saved = map[domain.UserID][]domain.ProjectID{}
	}
	f.saved[uid] = ids
	return nil
}
func (f *fakeScopeMeta) GetEscalationPolicy(_ context.Context, _ domain.OrgID, id domain.EscalationPolicyID) (*domain.EscalationPolicy, error) {
	return f.policies[id], nil
}
func (f *fakeScopeMeta) GetDefaultEscalationPolicy(context.Context, domain.OrgID) (*domain.EscalationPolicy, error) {
	return f.defaultPol, nil
}
func (f *fakeScopeMeta) ListRotations(context.Context, domain.OrgID) ([]domain.Rotation, error) {
	return f.rotations, nil
}

func polID(s string) *domain.EscalationPolicyID {
	id := domain.EscalationPolicyID(s)
	return &id
}

// baseScopeMeta: admin actor, a target contractor, two projects. Project B has
// a policy that pages the contractor directly.
func baseScopeMeta() *fakeScopeMeta {
	return &fakeScopeMeta{
		memberships: []domain.Membership{
			{OrgID: "o1", UserID: "u_admin", Role: domain.RoleAdmin},
			{OrgID: "o1", UserID: "u_target", Role: domain.RoleViewer},
		},
		projects: []domain.Project{
			{ID: "p_a", OrgID: "o1", Name: "Client A"},
			{ID: "p_b", OrgID: "o1", Name: "Client B", PolicyID: polID("ep_b")},
		},
		policies: map[domain.EscalationPolicyID]*domain.EscalationPolicy{
			"ep_b": {ID: "ep_b", Stages: []domain.EscalationStage{
				{UserIDs: []domain.UserID{"u_target"}},
			}},
		},
		defaultPol: &domain.EscalationPolicy{ID: "ep_default", IsDefault: true},
	}
}

func postScope(t *testing.T, meta ScopeMetaStore, actor domain.UserID, target string, projectIDs ...string) *httptest.ResponseRecorder {
	t.Helper()
	form := make([]string, 0, len(projectIDs))
	for _, id := range projectIDs {
		form = append(form, "project_id="+id)
	}
	req := httptest.NewRequest("POST", "/members/"+target+"/scope", strings.NewReader(strings.Join(form, "&")))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("user_id", target)
	ctx := auth.WithUserForTest(req.Context(), actor)
	ctx = auth.WithActiveOrgForTest(ctx, "o1")
	rec := httptest.NewRecorder()
	NewScopeHandler(meta).Set(rec, req.WithContext(ctx))
	return rec
}

// The decision taken with the spec: a member must be able to open the project
// they get paged for. Refuse the scope rather than silently pulling them off
// the roster — the alternative is a page that never arrives at 3am.
func TestScope_RefusedWhenItWouldOrphanAnOnCallDuty(t *testing.T) {
	meta := baseScopeMeta()
	rec := postScope(t, meta, "u_admin", "u_target", "p_a")

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Client B") {
		t.Errorf("error must name the conflicting project, got: %s", rec.Body.String())
	}
	if _, ok := meta.saved["u_target"]; ok {
		t.Error("scope was written despite the conflict")
	}
}

// Same duty, but the scope includes the project that pages them: allowed.
func TestScope_AllowedWhenTheOnCallProjectIsIncluded(t *testing.T) {
	meta := baseScopeMeta()
	rec := postScope(t, meta, "u_admin", "u_target", "p_a", "p_b")

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	if got := meta.saved["u_target"]; len(got) != 2 {
		t.Fatalf("saved scope = %v, want both projects", got)
	}
}

// The rotation path: the policy names a rotation rather than the user, and the
// user is on that rotation's roster. Rotations carry no project of their own,
// so this link is only visible walking project → policy → stage → rotation.
func TestScope_RefusedThroughARotationRoster(t *testing.T) {
	meta := baseScopeMeta()
	meta.policies["ep_b"] = &domain.EscalationPolicy{ID: "ep_b", Stages: []domain.EscalationStage{
		{OnCallTargets: []domain.OnCallTarget{{RotationID: "rot_1"}}},
	}}
	meta.rotations = []domain.Rotation{
		{ID: "rot_1", OrgID: "o1", UserIDs: []domain.UserID{"someone", "u_target"}},
	}

	rec := postScope(t, meta, "u_admin", "u_target", "p_a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 — the rotation roster must be walked too", rec.Code)
	}
}

func TestScope_NoConflictWhenNothingPagesThem(t *testing.T) {
	meta := baseScopeMeta()
	meta.policies["ep_b"] = &domain.EscalationPolicy{ID: "ep_b", Stages: []domain.EscalationStage{
		{UserIDs: []domain.UserID{"someone_else"}},
	}}
	rec := postScope(t, meta, "u_admin", "u_target", "p_a")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
}

// Clearing a scope can never orphan a duty — it widens access — so it skips
// the check entirely.
func TestScope_ClearingIsAlwaysAllowed(t *testing.T) {
	meta := baseScopeMeta()
	rec := postScope(t, meta, "u_admin", "u_target")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	if got, ok := meta.saved["u_target"]; !ok || len(got) != 0 {
		t.Fatalf("saved = %v, want an empty scope", got)
	}
}
