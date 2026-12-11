// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// SeedDemoOrg lives close to the storage layer (uses domain.MetaStore) so
// we exercise it against a real in-memory SQLite — same code path as the
// VM. Confirms idempotency and rotation reuse.
func TestSeedDemoOrg_IdempotentAndCreatesRotation(t *testing.T) {
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)

	// Bootstrap: needs an org. Reuse the self_hosted bootstrap path.
	if err := SelfHostedBootstrap(ctx, meta, Config{
		InitAdminEmail: "admin@example.com",
		InitAdminPass:  "test-pass-12345",
	}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// First seed.
	if err := SeedDemoOrg(ctx, meta, SeedDemoOrgConfig{}); err != nil {
		t.Fatalf("seed (1st): %v", err)
	}
	memberships, _ := meta.ListMembershipsForOrg(ctx, "self")
	// 1 owner from bootstrap + 12 demo users.
	if len(memberships) != 13 {
		t.Errorf("after 1st seed: memberships=%d, want 13 (1 owner + 12 demo)", len(memberships))
	}
	rotations, _ := meta.ListRotations(ctx, "self")
	if len(rotations) != 1 {
		t.Fatalf("after 1st seed: rotations=%d, want 1", len(rotations))
	}
	if rotations[0].Name != "Backend Team" {
		t.Errorf("rotation name = %q, want Backend Team", rotations[0].Name)
	}
	if len(rotations[0].UserIDs) != 6 {
		t.Errorf("rotation roster size = %d, want 6", len(rotations[0].UserIDs))
	}
	// Anchor must be in the past (modulo math relies on it).
	if !rotations[0].AnchorAt.Before(time.Now().UTC()) {
		t.Errorf("anchor %v is not in the past", rotations[0].AnchorAt)
	}
	rotID := rotations[0].ID

	// Second seed: no new users, no new rotation.
	if err := SeedDemoOrg(ctx, meta, SeedDemoOrgConfig{}); err != nil {
		t.Fatalf("seed (2nd): %v", err)
	}
	memberships2, _ := meta.ListMembershipsForOrg(ctx, "self")
	if len(memberships2) != 13 {
		t.Errorf("after 2nd seed: memberships=%d, want still 13", len(memberships2))
	}
	rotations2, _ := meta.ListRotations(ctx, "self")
	if len(rotations2) != 1 {
		t.Errorf("after 2nd seed: rotations=%d, want still 1", len(rotations2))
	}
	if rotations2[0].ID != rotID {
		t.Errorf("rotation ID changed: %s → %s (must be reused)", rotID, rotations2[0].ID)
	}

	// Resolver should pick the primary on-call right now.
	uid, err := meta.ResolveOnCall(ctx, "self", rotID, 0, time.Now().UTC())
	if err != nil {
		t.Fatalf("ResolveOnCall: %v", err)
	}
	if uid == nil {
		t.Fatal("ResolveOnCall returned nil — rotation should always have a current on-call")
	}
	if !containsUserID(rotations2[0].UserIDs, *uid) {
		t.Errorf("on-call uid %s not in roster %v", *uid, rotations2[0].UserIDs)
	}
}

func containsUserID(list []domain.UserID, want domain.UserID) bool {
	for _, u := range list {
		if u == want {
			return true
		}
	}
	return false
}
