// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// seedAgentCreator creates org_1, project p_a and p_b, and a user with role in
// the org, and returns the user id.
func seedAgentCreator(t *testing.T, s *MetaStore, email, role string) domain.UserID {
	t.Helper()
	ctx := context.Background()
	if _, err := s.GetOrg(ctx, "org_1"); errors.Is(err, domain.ErrNotFound) {
		mustOrg(t, s)
		for _, p := range []domain.ProjectID{"p_a", "p_b"} {
			if err := s.CreateProject(ctx, &domain.Project{ID: p, OrgID: "org_1", Slug: string(p), Name: string(p), CreatedAt: time.Now()}); err != nil {
				t.Fatalf("CreateProject: %v", err)
			}
		}
	}
	uid := domain.UserID("u_" + email)
	if err := s.CreateUser(ctx, &domain.User{ID: uid, Email: email, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := s.AddMembership(ctx, &domain.Membership{OrgID: "org_1", UserID: uid, Role: role, JoinedAt: time.Now(), Source: "manual"}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	return uid
}

func mintTestAgentKey(t *testing.T, s *MetaStore, uid domain.UserID, now time.Time) (*domain.AgentKey, string) {
	t.Helper()
	k, plaintext, err := domain.NewAgentKey("org_1", uid, "ci", domain.AgentGrant{
		ProjectIDs: []domain.ProjectID{"p_a", "p_b"},
		Signals:    []string{domain.SignalErrors, domain.SignalLogsApp},
		Access:     domain.AgentAccessTriage,
		Privacy:    domain.AgentPrivacyRaw,
	}, 30, now)
	if err != nil {
		t.Fatalf("NewAgentKey: %v", err)
	}
	if err := s.CreateAgentKey(context.Background(), k); err != nil {
		t.Fatalf("CreateAgentKey: %v", err)
	}
	return k, plaintext
}

func TestAgentKeyLookupHydratesCreatorRights(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	uid := seedAgentCreator(t, s, "dev@example.com", domain.RoleResponder)
	k, plaintext := mintTestAgentKey(t, s, uid, now)

	p, err := s.LookupAgentKeyByHash(ctx, domain.HashAPIKey(plaintext), now)
	if err != nil {
		t.Fatalf("LookupAgentKeyByHash: %v", err)
	}
	if p.Key.ID != k.ID || p.Key.OrgID != "org_1" || p.Creator.Role != domain.RoleResponder || p.CreatorEmail != "dev@example.com" {
		t.Fatalf("principal = %+v", p)
	}
	if !slices.Equal(p.Key.Grant.ProjectIDs, []domain.ProjectID{"p_a", "p_b"}) || p.Key.Grant.Access != domain.AgentAccessTriage || p.Key.Grant.Privacy != domain.AgentPrivacyRaw {
		t.Fatalf("grant did not round-trip: %+v", p.Key.Grant)
	}
	if len(p.Creator.ProjectIDs) != 0 {
		t.Fatalf("unscoped creator: projects = %v", p.Creator.ProjectIDs)
	}

	if err := s.SetMemberProjectScope(ctx, "org_1", uid, []domain.ProjectID{"p_a"}); err != nil {
		t.Fatalf("SetMemberProjectScope: %v", err)
	}
	p, err = s.LookupAgentKeyByHash(ctx, domain.HashAPIKey(plaintext), now)
	if err != nil || !slices.Equal(p.Creator.ProjectIDs, []domain.ProjectID{"p_a"}) {
		t.Fatalf("scoped creator: %v %+v", err, p)
	}

	if _, err := s.LookupAgentKeyByHash(ctx, domain.HashAPIKey("kagt_wrong"), now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("wrong token: err = %v, want ErrNotFound", err)
	}
	if _, err := s.LookupAgentKeyByHash(ctx, domain.HashAPIKey(plaintext), k.ExpiresAt); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("at expiry: err = %v, want ErrNotFound", err)
	}

	if err := s.TouchAgentKey(ctx, "org_1", k.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("TouchAgentKey: %v", err)
	}
	if err := s.RevokeAgentKey(ctx, "org_1", k.ID, uid, domain.AgentRevokeManual, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeAgentKey: %v", err)
	}
	if _, err := s.LookupAgentKeyByHash(ctx, domain.HashAPIKey(plaintext), now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoked: err = %v, want ErrNotFound", err)
	}
	got, err := s.GetAgentKey(ctx, "org_1", k.ID)
	if err != nil {
		t.Fatalf("GetAgentKey: %v", err)
	}
	if got.LastUsedAt == nil || got.RevokedAt == nil || got.RevokedBy == nil || *got.RevokedBy != uid || got.RevokeReason != domain.AgentRevokeManual {
		t.Fatalf("revoked key = %+v", got)
	}
}

func TestListAgentKeysNewestFirstPerOwner(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	dev := seedAgentCreator(t, s, "dev@example.com", domain.RoleResponder)
	ops := seedAgentCreator(t, s, "ops@example.com", domain.RoleAdmin)
	first, _ := mintTestAgentKey(t, s, dev, now)
	second, _ := mintTestAgentKey(t, s, ops, now.Add(time.Minute))
	third, _ := mintTestAgentKey(t, s, dev, now.Add(2*time.Minute))
	if err := s.RevokeAgentKey(ctx, "org_1", first.ID, dev, domain.AgentRevokeManual, now); err != nil {
		t.Fatalf("RevokeAgentKey: %v", err)
	}
	idsOf := func(keys []domain.AgentKey) []domain.AgentKeyID {
		var out []domain.AgentKeyID
		for _, k := range keys {
			out = append(out, k.ID)
		}
		return out
	}

	all, err := s.ListAgentKeys(ctx, "org_1", "")
	if err != nil || !slices.Equal(idsOf(all), []domain.AgentKeyID{third.ID, second.ID, first.ID}) {
		t.Fatalf("every key = %v, %v; want newest first, revoked included", idsOf(all), err)
	}
	mine, err := s.ListAgentKeys(ctx, "org_1", dev)
	if err != nil || !slices.Equal(idsOf(mine), []domain.AgentKeyID{third.ID, first.ID}) || mine[1].RevokedAt == nil {
		t.Fatalf("dev's keys = %v, %v; want dev's two, the revoked one marked", idsOf(mine), err)
	}
	mustOrgForRouting(t, ctx, s, "org_2")
	if other, err := s.ListAgentKeys(ctx, "org_2", ""); err != nil || len(other) != 0 {
		t.Fatalf("another org's keys = %v, %v; want none", idsOf(other), err)
	}
}

func TestRemoveMembershipRevokesAgentKeys(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	leaver := seedAgentCreator(t, s, "leaver@example.com", domain.RoleAdmin)
	stayer := seedAgentCreator(t, s, "stayer@example.com", domain.RoleAdmin)
	leaverKey, leaverToken := mintTestAgentKey(t, s, leaver, now)
	_, stayerToken := mintTestAgentKey(t, s, stayer, now)

	if err := s.RemoveMembership(ctx, "org_1", leaver); err != nil {
		t.Fatalf("RemoveMembership: %v", err)
	}
	if _, err := s.LookupAgentKeyByHash(ctx, domain.HashAPIKey(leaverToken), now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("removed creator's key: err = %v, want ErrNotFound", err)
	}
	got, err := s.GetAgentKey(ctx, "org_1", leaverKey.ID)
	if err != nil || got.RevokedAt == nil || got.RevokeReason != domain.AgentRevokeMemberRemoved {
		t.Fatalf("removed creator's key = %+v, %v; want revoked with member_removed", got, err)
	}
	if _, err := s.LookupAgentKeyByHash(ctx, domain.HashAPIKey(stayerToken), now); err != nil {
		t.Fatalf("another member's key must survive: %v", err)
	}
	ms, _ := s.ListMembershipsForOrg(ctx, "org_1")
	for _, m := range ms {
		if m.UserID == leaver {
			t.Fatal("membership was not removed")
		}
	}
}
