// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func scopeStore(t *testing.T, role string) (*MetaStore, context.Context) {
	t.Helper()
	meta, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := meta.CreateOrg(ctx, &domain.Org{ID: "o1", Name: "Acme", Plan: "self_hosted", CreatedAt: now}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if err := meta.CreateUser(ctx, &domain.User{ID: "u1", Email: "contractor@example.com", CreatedAt: now}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := meta.AddMembership(ctx, &domain.Membership{OrgID: "o1", UserID: "u1", Role: role, JoinedAt: now, Source: "manual"}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
	for _, p := range []struct{ id, name string }{{"p_a", "Client A"}, {"p_b", "Client B"}} {
		if err := meta.CreateProject(ctx, &domain.Project{ID: domain.ProjectID(p.id), OrgID: "o1", Slug: p.id, Name: p.name, CreatedAt: now}); err != nil {
			t.Fatalf("CreateProject: %v", err)
		}
	}
	return meta, ctx
}

func TestMemberProjectScope_SetGetClear(t *testing.T) {
	meta, ctx := scopeStore(t, domain.RoleViewer)

	// The default that keeps the migration a no-op for every existing install.
	got, err := meta.GetMemberProjectScope(ctx, "o1", "u1")
	if err != nil {
		t.Fatalf("GetMemberProjectScope: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("fresh member has scope %v, want none (= all projects)", got)
	}

	if err := meta.SetMemberProjectScope(ctx, "o1", "u1", []domain.ProjectID{"p_a"}); err != nil {
		t.Fatalf("SetMemberProjectScope: %v", err)
	}
	got, _ = meta.GetMemberProjectScope(ctx, "o1", "u1")
	if len(got) != 1 || got[0] != "p_a" {
		t.Fatalf("scope = %v, want [p_a]", got)
	}

	// Replace, not append.
	if err := meta.SetMemberProjectScope(ctx, "o1", "u1", []domain.ProjectID{"p_b"}); err != nil {
		t.Fatalf("re-scope: %v", err)
	}
	got, _ = meta.GetMemberProjectScope(ctx, "o1", "u1")
	if len(got) != 1 || got[0] != "p_b" {
		t.Fatalf("scope = %v, want [p_b] — Set must replace, not accumulate", got)
	}

	if err := meta.SetMemberProjectScope(ctx, "o1", "u1", nil); err != nil {
		t.Fatalf("clear scope: %v", err)
	}
	got, _ = meta.GetMemberProjectScope(ctx, "o1", "u1")
	if len(got) != 0 {
		t.Fatalf("scope = %v after clear, want none", got)
	}
}

// Scoping an owner or admin locks them out of the org settings they are
// responsible for. The invariant lives at the store, not in a template.
func TestMemberProjectScope_RejectsOrgManagers(t *testing.T) {
	for _, role := range []string{domain.RoleOwner, domain.RoleAdmin} {
		meta, ctx := scopeStore(t, role)
		err := meta.SetMemberProjectScope(ctx, "o1", "u1", []domain.ProjectID{"p_a"})
		if !errors.Is(err, ErrCannotScopeManager) {
			t.Fatalf("role %s: err = %v, want ErrCannotScopeManager", role, err)
		}
		// Clearing a manager's (empty) scope stays legal — it is a no-op, and
		// rejecting it would make "save with nothing ticked" fail confusingly.
		if err := meta.SetMemberProjectScope(ctx, "o1", "u1", nil); err != nil {
			t.Fatalf("role %s: clearing scope should be allowed, got %v", role, err)
		}
	}
}

func TestMemberProjectScope_CascadesOnMembershipRemoval(t *testing.T) {
	meta, ctx := scopeStore(t, domain.RoleViewer)
	if err := meta.SetMemberProjectScope(ctx, "o1", "u1", []domain.ProjectID{"p_a"}); err != nil {
		t.Fatalf("SetMemberProjectScope: %v", err)
	}
	if err := meta.RemoveMembership(ctx, "o1", "u1"); err != nil {
		t.Fatalf("RemoveMembership: %v", err)
	}
	var n int
	if err := meta.db.SQL().QueryRowContext(ctx,
		`SELECT count(*) FROM membership_projects WHERE org_id = 'o1' AND user_id = 'u1'`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("%d orphaned scope rows survived the membership removal", n)
	}
}

func TestMemberProjectScope_RejectsUnknownProject(t *testing.T) {
	meta, ctx := scopeStore(t, domain.RoleViewer)
	if err := meta.SetMemberProjectScope(ctx, "o1", "u1", []domain.ProjectID{"p_nope"}); err == nil {
		t.Fatal("scoping to a non-existent project succeeded; the FK must reject it")
	}
	// And the failed write must not have left the previous state mangled.
	got, _ := meta.GetMemberProjectScope(ctx, "o1", "u1")
	if len(got) != 0 {
		t.Fatalf("scope = %v after a failed write, want none", got)
	}
}
