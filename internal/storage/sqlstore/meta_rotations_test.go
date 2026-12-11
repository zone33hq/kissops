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

// seedRotationOrg sets up an org with three members so we have valid roster
// targets. Reuses seedOrgWithUser from meta_alerts_collab_test.go.
func seedRotationOrg(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID) (alice, bob, charlie domain.UserID) {
	t.Helper()
	alice, bob, charlie = "u_alice", "u_bob", "u_charlie"
	seedOrgWithUser(t, ctx, m, orgID, alice, "alice@example.com")
	// seedOrgWithUser inserts the org on the first call only; the subsequent
	// calls reuse it. CreateOrg returning an "already exists" error on the
	// second call would tank the test, so swap to direct user+membership.
	for _, u := range []struct {
		id    domain.UserID
		email string
	}{
		{bob, "bob@example.com"},
		{charlie, "charlie@example.com"},
	} {
		if err := m.CreateUser(ctx, &domain.User{ID: u.id, Email: u.email, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatalf("CreateUser %s: %v", u.id, err)
		}
		if err := m.AddMembership(ctx, &domain.Membership{
			OrgID: orgID, UserID: u.id, Role: "responder",
			JoinedAt: time.Now().UTC(), Source: "manual",
		}); err != nil {
			t.Fatalf("AddMembership %s: %v", u.id, err)
		}
	}
	return alice, bob, charlie
}

func newTestRotation(orgID domain.OrgID, id domain.RotationID, anchor time.Time, roster []domain.UserID) *domain.Rotation {
	return &domain.Rotation{
		ID:          id,
		OrgID:       orgID,
		Name:        "Backend Team",
		Cadence:     domain.RotationCadenceWeekly,
		HandoffDay:  "monday",
		HandoffTime: "09:00",
		Timezone:    "Europe/Paris",
		AnchorAt:    anchor,
		UserIDs:     roster,
		CreatedAt:   time.Now().UTC(),
	}
}

func TestRotation_CreateGetListUpdate(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	alice, bob, charlie := seedRotationOrg(t, ctx, m, "o1")

	anchor := time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)
	r := newTestRotation("o1", "rot_1", anchor, []domain.UserID{alice, bob, charlie})
	if err := m.CreateRotation(ctx, r); err != nil {
		t.Fatalf("CreateRotation: %v", err)
	}

	got, err := m.GetRotation(ctx, "o1", "rot_1")
	if err != nil {
		t.Fatalf("GetRotation: %v", err)
	}
	if got.Name != "Backend Team" || got.Cadence != "weekly" || got.Timezone != "Europe/Paris" {
		t.Errorf("roundtrip lost fields: %+v", got)
	}
	if len(got.UserIDs) != 3 || got.UserIDs[0] != alice || got.UserIDs[2] != charlie {
		t.Errorf("roster order lost: %v", got.UserIDs)
	}
	if !got.AnchorAt.Equal(anchor) {
		t.Errorf("anchor lost: %v", got.AnchorAt)
	}

	list, err := m.ListRotations(ctx, "o1")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListRotations: err=%v len=%d", err, len(list))
	}

	// Update: rename + reorder roster.
	got.Name = "Renamed"
	got.UserIDs = []domain.UserID{bob, alice, charlie}
	if err := m.UpdateRotation(ctx, got); err != nil {
		t.Fatalf("UpdateRotation: %v", err)
	}
	got2, _ := m.GetRotation(ctx, "o1", "rot_1")
	if got2.Name != "Renamed" {
		t.Errorf("rename didn't stick: %s", got2.Name)
	}
	if got2.UserIDs[0] != bob {
		t.Errorf("reorder didn't stick: %v", got2.UserIDs)
	}
}

func TestRotation_TenantIsolation(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	alice, _, _ := seedRotationOrg(t, ctx, m, "o1")
	// Separate org with one user.
	seedOrgWithUser(t, ctx, m, "o2", "u_eve", "eve@example.com")

	anchor := time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)

	// Cross-tenant roster: o1 rotation contains u_eve → must reject.
	bad := newTestRotation("o1", "rot_bad", anchor, []domain.UserID{alice, "u_eve"})
	err := m.CreateRotation(ctx, bad)
	if err == nil {
		t.Fatalf("CreateRotation with cross-tenant member must error")
	}
	if !strings.Contains(err.Error(), "not a member") {
		t.Errorf("error doesn't mention membership: %v", err)
	}

	// Valid o1 rotation.
	good := newTestRotation("o1", "rot_good", anchor, []domain.UserID{alice})
	if err := m.CreateRotation(ctx, good); err != nil {
		t.Fatalf("CreateRotation: %v", err)
	}
	// o2 cannot Get it.
	if _, err := m.GetRotation(ctx, "o2", "rot_good"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("cross-tenant Get returned %v, want ErrNotFound", err)
	}
	// And o2's ListRotations should not see it.
	o2List, _ := m.ListRotations(ctx, "o2")
	if len(o2List) != 0 {
		t.Errorf("o2 list returned %d rows, want 0", len(o2List))
	}
}

func TestRotation_Validation(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	alice, _, _ := seedRotationOrg(t, ctx, m, "o1")
	anchor := time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		mut  func(*domain.Rotation)
	}{
		{"empty name", func(r *domain.Rotation) { r.Name = "  " }},
		{"unknown cadence", func(r *domain.Rotation) { r.Cadence = "fortnightly" }},
		{"bad timezone", func(r *domain.Rotation) { r.Timezone = "Mars/Olympus_Mons" }},
		{"empty roster", func(r *domain.Rotation) { r.UserIDs = nil }},
		{"duplicate roster entry", func(r *domain.Rotation) { r.UserIDs = []domain.UserID{alice, alice} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRotation("o1", domain.RotationID("rot_"+tc.name), anchor, []domain.UserID{alice})
			tc.mut(r)
			if err := m.CreateRotation(ctx, r); err == nil {
				t.Errorf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestResolveOnCall_OverrideAware(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	alice, bob, charlie := seedRotationOrg(t, ctx, m, "o1")

	anchor := time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)
	r := newTestRotation("o1", "rot_1", anchor, []domain.UserID{alice, bob, charlie})
	if err := m.CreateRotation(ctx, r); err != nil {
		t.Fatal(err)
	}

	// No override: at anchor, primary = alice, secondary = bob.
	at := anchor
	u, err := m.ResolveOnCall(ctx, "o1", "rot_1", 0, at)
	if err != nil || u == nil || *u != alice {
		t.Fatalf("primary at anchor = %v err=%v, want alice", u, err)
	}
	u, _ = m.ResolveOnCall(ctx, "o1", "rot_1", 1, at)
	if u == nil || *u != bob {
		t.Errorf("secondary at anchor = %v, want bob", u)
	}

	// Override: charlie takes the pager from anchor → anchor+4h.
	ov := &domain.RotationOverride{
		ID:         "ovr_1",
		RotationID: "rot_1",
		OrgID:      "o1",
		UserID:     charlie,
		StartsAt:   anchor,
		EndsAt:     anchor.Add(4 * time.Hour),
		CreatedBy:  charlie,
		CreatedAt:  anchor,
	}
	if err := m.CreateRotationOverride(ctx, ov); err != nil {
		t.Fatalf("CreateRotationOverride: %v", err)
	}

	// Primary at anchor+1h: charlie (override active).
	u, _ = m.ResolveOnCall(ctx, "o1", "rot_1", 0, anchor.Add(1*time.Hour))
	if u == nil || *u != charlie {
		t.Errorf("primary during override = %v, want charlie", u)
	}
	// Secondary at anchor+1h: still bob (override does NOT shift secondary).
	u, _ = m.ResolveOnCall(ctx, "o1", "rot_1", 1, anchor.Add(1*time.Hour))
	if u == nil || *u != bob {
		t.Errorf("secondary during override = %v, want bob (unchanged)", u)
	}
	// After ends_at: reverts to alice.
	u, _ = m.ResolveOnCall(ctx, "o1", "rot_1", 0, anchor.Add(5*time.Hour))
	if u == nil || *u != alice {
		t.Errorf("primary post-override = %v, want alice", u)
	}

	// Second overlapping override (most-recent wins).
	ov2 := &domain.RotationOverride{
		ID:         "ovr_2",
		RotationID: "rot_1",
		OrgID:      "o1",
		UserID:     bob,
		StartsAt:   anchor,
		EndsAt:     anchor.Add(2 * time.Hour),
		CreatedBy:  bob,
		CreatedAt:  anchor.Add(30 * time.Minute), // later than ovr_1
	}
	if err := m.CreateRotationOverride(ctx, ov2); err != nil {
		t.Fatalf("CreateRotationOverride 2: %v", err)
	}
	u, _ = m.ResolveOnCall(ctx, "o1", "rot_1", 0, anchor.Add(1*time.Hour))
	if u == nil || *u != bob {
		t.Errorf("primary with overlapping overrides = %v, want bob (most-recent)", u)
	}

	// Cancel the most-recent: charlie's override is the only active one.
	if err := m.CancelRotationOverride(ctx, "o1", "ovr_2", anchor.Add(45*time.Minute)); err != nil {
		t.Fatalf("CancelRotationOverride: %v", err)
	}
	u, _ = m.ResolveOnCall(ctx, "o1", "rot_1", 0, anchor.Add(1*time.Hour))
	if u == nil || *u != charlie {
		t.Errorf("primary after cancel = %v, want charlie", u)
	}
}

func TestRemoveUserFromAllRotations(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	alice, bob, charlie := seedRotationOrg(t, ctx, m, "o1")

	anchor := time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)
	for _, id := range []domain.RotationID{"rot_a", "rot_b"} {
		r := newTestRotation("o1", id, anchor, []domain.UserID{alice, bob, charlie})
		if err := m.CreateRotation(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	affected, err := m.RemoveUserFromAllRotations(ctx, "o1", bob)
	if err != nil {
		t.Fatalf("RemoveUserFromAllRotations: %v", err)
	}
	if len(affected) != 2 {
		t.Errorf("affected = %v, want 2 rotations modified", affected)
	}

	// Both rotations no longer contain bob.
	for _, id := range []domain.RotationID{"rot_a", "rot_b"} {
		r, _ := m.GetRotation(ctx, "o1", id)
		for _, u := range r.UserIDs {
			if u == bob {
				t.Errorf("%s still contains bob: %v", id, r.UserIDs)
			}
		}
		if len(r.UserIDs) != 2 {
			t.Errorf("%s roster = %v, want 2 users", id, r.UserIDs)
		}
	}

	// Idempotent: running again removes nothing.
	affected, _ = m.RemoveUserFromAllRotations(ctx, "o1", bob)
	if len(affected) != 0 {
		t.Errorf("second sweep affected = %v, want 0", affected)
	}
}

func TestRotation_DeleteCascadesOverrides(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	alice, _, _ := seedRotationOrg(t, ctx, m, "o1")

	anchor := time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)
	r := newTestRotation("o1", "rot_1", anchor, []domain.UserID{alice})
	_ = m.CreateRotation(ctx, r)

	ov := &domain.RotationOverride{
		ID: "ovr_1", RotationID: "rot_1", OrgID: "o1",
		UserID: alice, StartsAt: anchor, EndsAt: anchor.Add(time.Hour),
		CreatedBy: alice, CreatedAt: anchor,
	}
	_ = m.CreateRotationOverride(ctx, ov)

	if err := m.DeleteRotation(ctx, "o1", "rot_1"); err != nil {
		t.Fatalf("DeleteRotation: %v", err)
	}
	// Override should be gone too (ON DELETE CASCADE).
	overrides, _ := m.ListActiveOverrides(ctx, "o1", "rot_1", anchor.Add(30*time.Minute))
	if len(overrides) != 0 {
		t.Errorf("override survived rotation delete: %v", overrides)
	}
}
