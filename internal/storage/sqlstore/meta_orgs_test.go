// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func newTestStore(t *testing.T) (*MetaStore, *DB) {
	t.Helper()
	db, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return NewMetaStore(db), db
}

func TestCreateAndGetOrg(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	org := &domain.Org{
		ID:        "org_1",
		Name:      "Acme",
		Plan:      "self_hosted",
		CreatedAt: now,
	}
	if err := s.CreateOrg(ctx, org); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}

	got, err := s.GetOrg(ctx, "org_1")
	if err != nil {
		t.Fatalf("GetOrg: %v", err)
	}
	if got.Name != "Acme" || got.Plan != "self_hosted" {
		t.Fatalf("unexpected org: %+v", got)
	}
	if !got.CreatedAt.Equal(now) {
		t.Fatalf("CreatedAt mismatch: got %v want %v", got.CreatedAt, now)
	}
}

func TestGetOrg_NotFound(t *testing.T) {
	s, _ := newTestStore(t)
	_, err := s.GetOrg(context.Background(), "missing")
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestCreateOrg_DuplicateID(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	org := &domain.Org{ID: "dup", Name: "x", Plan: "self_hosted", CreatedAt: time.Now()}
	if err := s.CreateOrg(ctx, org); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := s.CreateOrg(ctx, org); err == nil {
		t.Fatal("want error on duplicate, got nil")
	}
}

// mustCreateOrg is a small helper for the new tests below: they need several
// orgs with controlled names and no other org fields matter.
func mustCreateOrg(t *testing.T, s *MetaStore, id domain.OrgID, name string, at time.Time) {
	t.Helper()
	if err := s.CreateOrg(context.Background(), &domain.Org{
		ID: id, Name: name, Plan: "saas_starter", CreatedAt: at,
	}); err != nil {
		t.Fatalf("mustCreateOrg %s: %v", id, err)
	}
}

func TestListOrgsForUserOrdersByJoinedAtThenName(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 9, 16, 9, 0, 0, 0, time.UTC)

	mustCreateOrg(t, s, "org_b", "Bravo", t0)
	mustCreateOrg(t, s, "org_a", "Alpha", t0)
	mustCreateOrg(t, s, "org_c", "Charlie", t0)
	uid := domain.UserID("u_1")
	if err := s.CreateUser(ctx, &domain.User{ID: uid, Email: "u1@example.com", CreatedAt: t0}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	// org_b and org_a join at the same instant: name breaks the tie. org_c
	// joins an hour later and must sort last regardless of its name.
	for _, m := range []struct {
		org domain.OrgID
		at  time.Time
	}{
		{"org_b", t0},
		{"org_a", t0},
		{"org_c", t0.Add(time.Hour)},
	} {
		if err := s.AddMembership(ctx, &domain.Membership{
			OrgID: m.org, UserID: uid, Role: domain.RoleViewer, JoinedAt: m.at, Source: "manual",
		}); err != nil {
			t.Fatalf("AddMembership %s: %v", m.org, err)
		}
	}

	got, err := s.ListOrgsForUser(ctx, uid)
	if err != nil {
		t.Fatalf("ListOrgsForUser: %v", err)
	}
	want := []domain.OrgID{"org_a", "org_b", "org_c"}
	if len(got) != len(want) {
		t.Fatalf("got %d orgs, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].OrgID != w {
			t.Fatalf("position %d: got %s, want %s (%+v)", i, got[i].OrgID, w, got)
		}
	}
	if got[0].Name != "Alpha" || got[0].Role != domain.RoleViewer {
		t.Fatalf("got[0] = %+v", got[0])
	}

	none, err := s.ListOrgsForUser(ctx, "u_nobody")
	if err != nil || len(none) != 0 {
		t.Fatalf("ListOrgsForUser(nobody) = %+v, %v; want empty", none, err)
	}
}

func TestCountOrgsOwnedAndCreatedSince(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 9, 16, 9, 0, 0, 0, time.UTC)
	uid := domain.UserID("u_owner")
	if err := s.CreateUser(ctx, &domain.User{ID: uid, Email: "owner@example.com", CreatedAt: t0}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	mustCreateOrg(t, s, "org_old", "Old", t0)
	if err := s.AddMembership(ctx, &domain.Membership{
		OrgID: "org_old", UserID: uid, Role: domain.RoleOwner, JoinedAt: t0.Add(-48 * time.Hour), Source: domain.MembershipSourceCreated,
	}); err != nil {
		t.Fatalf("AddMembership org_old: %v", err)
	}
	mustCreateOrg(t, s, "org_new", "New", t0)
	if err := s.AddMembership(ctx, &domain.Membership{
		OrgID: "org_new", UserID: uid, Role: domain.RoleOwner, JoinedAt: t0, Source: domain.MembershipSourceCreated,
	}); err != nil {
		t.Fatalf("AddMembership org_new: %v", err)
	}
	mustCreateOrg(t, s, "org_invited", "Invited", t0)
	if err := s.AddMembership(ctx, &domain.Membership{
		OrgID: "org_invited", UserID: uid, Role: domain.RoleAdmin, JoinedAt: t0, Source: "invitation",
	}); err != nil {
		t.Fatalf("AddMembership org_invited: %v", err)
	}

	if owned, err := s.CountOrgsOwned(ctx, uid); err != nil || owned != 2 {
		t.Fatalf("CountOrgsOwned = %d, %v; want 2 (the admin membership does not count)", owned, err)
	}
	if n, err := s.CountOrgsCreatedSince(ctx, uid, t0.Add(-24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("CountOrgsCreatedSince(24h) = %d, %v; want 1 (org_old is 48h old)", n, err)
	}
	if n, err := s.CountOrgsCreatedSince(ctx, uid, t0.Add(-72*time.Hour)); err != nil || n != 2 {
		t.Fatalf("CountOrgsCreatedSince(72h) = %d, %v; want 2", n, err)
	}
	if n, err := s.CountOrgsOwned(ctx, "u_nobody"); err != nil || n != 0 {
		t.Fatalf("CountOrgsOwned(nobody) = %d, %v; want 0", n, err)
	}
}

func TestCreateOrgWithOwnerCreatesOrgMembershipAndRetention(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("u_owner")
	if err := s.CreateUser(ctx, &domain.User{ID: owner, Email: "owner@example.com", CreatedAt: now}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org := &domain.Org{ID: "org_new", Name: "New Co", Plan: "saas_starter", CreatedAt: now}
	rp := domain.DefaultSaaS(org.ID, now)
	if err := s.CreateOrgWithOwner(ctx, org, owner, &rp); err != nil {
		t.Fatalf("CreateOrgWithOwner: %v", err)
	}

	got, err := s.GetOrg(ctx, "org_new")
	if err != nil || got.Name != "New Co" || got.Plan != "saas_starter" {
		t.Fatalf("GetOrg = %+v, %v", got, err)
	}
	ms, err := s.ListMembershipsForOrg(ctx, "org_new")
	if err != nil || len(ms) != 1 || ms[0].UserID != owner || ms[0].Role != domain.RoleOwner || ms[0].Source != domain.MembershipSourceCreated {
		t.Fatalf("ListMembershipsForOrg = %+v, %v", ms, err)
	}
	pol, err := s.GetRetentionPolicy(ctx, "org_new")
	want := domain.DefaultSaaS("org_new", now)
	if err != nil || pol.ErrorsDays != want.ErrorsDays || pol.AgentAuditDays != want.AgentAuditDays {
		t.Fatalf("GetRetentionPolicy = %+v, %v; want %+v", pol, err, want)
	}
}

func TestCreateOrgWithOwnerRollsBackOnRetentionFailure(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("u_owner2")
	if err := s.CreateUser(ctx, &domain.User{ID: owner, Email: "owner2@example.com", CreatedAt: now}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org := &domain.Org{ID: "org_broken", Name: "Broken Co", Plan: "saas_starter", CreatedAt: now}
	// A retention policy naming an org that does not exist violates
	// retention_policies' FK to orgs(id) — a real, deterministic failure on
	// the retention insert specifically, with no mock needed.
	rp := domain.DefaultSaaS("org_does_not_exist", now)

	if err := s.CreateOrgWithOwner(ctx, org, owner, &rp); err == nil {
		t.Fatal("want an error when the retention insert violates its FK, got nil")
	}
	if _, err := s.GetOrg(ctx, "org_broken"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("org left behind after rollback: GetOrg err = %v, want ErrNotFound", err)
	}
	ms, err := s.ListMembershipsForOrg(ctx, "org_broken")
	if err != nil {
		t.Fatalf("ListMembershipsForOrg: %v", err)
	}
	if len(ms) != 0 {
		t.Fatalf("membership left behind after rollback: %+v", ms)
	}
}

// TestCreateOrgWithOwnerJoinsCompensatingDeleteError covers the fix-round-1
// finding: when the compensating delete itself fails, that failure must not
// be swallowed — it has to reach the caller alongside the original error,
// because a caller who only sees the retention failure would believe the
// rollback succeeded when it did not.
//
// A BEFORE DELETE trigger blocks the delete deterministically, without
// touching production code or needing a fault-injection seam: every orgs FK
// in this schema cascades, so there is no ordinary constraint that makes
// `DELETE FROM orgs` fail on its own.
func TestCreateOrgWithOwnerJoinsCompensatingDeleteError(t *testing.T) {
	s, db := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("u_owner3")
	if err := s.CreateUser(ctx, &domain.User{ID: owner, Email: "owner3@example.com", CreatedAt: now}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := db.Raw().Exec(`
		CREATE TRIGGER block_org_delete BEFORE DELETE ON orgs
		WHEN OLD.id = 'org_undeletable'
		BEGIN SELECT RAISE(ABORT, 'blocked for test'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	org := &domain.Org{ID: "org_undeletable", Name: "Undeletable Co", Plan: "saas_starter", CreatedAt: now}
	// Same FK-violation trigger as the rollback test: the retention insert
	// fails, which is what drives the compensating delete in the first place.
	rp := domain.DefaultSaaS("org_does_not_exist", now)

	err := s.CreateOrgWithOwner(ctx, org, owner, &rp)
	if err == nil {
		t.Fatal("want an error, got nil")
	}
	if !strings.Contains(err.Error(), "retention") {
		t.Fatalf("joined error lost the original retention failure: %v", err)
	}
	if !strings.Contains(err.Error(), "compensating delete") {
		t.Fatalf("joined error lost the compensating-delete failure: %v", err)
	}
	// Unlike the clean-rollback case, the delete itself failed here, so the
	// org is still there. That is the point of the fix: the caller now has a
	// signal instead of a silently orphaned org.
	if _, err := s.GetOrg(ctx, "org_undeletable"); err != nil {
		t.Fatalf("GetOrg: want the org to still exist since its delete failed, got %v", err)
	}
}
