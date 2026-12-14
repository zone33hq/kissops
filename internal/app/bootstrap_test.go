// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// TestBootstrapRepairsAMissingRetentionPolicyOnReboot is the regression test
// for the crash-window landmine: SelfHostedBootstrap is not transactional, so
// a crash between CreateOrg and the retention-policy upsert can leave "self"
// created but policy-less forever — the early-return guard
// (`if _, err := meta.GetOrg(ctx, "self"); err == nil { return nil }`) never
// looks at the policy again on any later boot.
//
// With the retention/partition-drop work on this branch, a policy-less org
// now holds the Postgres partition drop for the WHOLE instance every pass
// (retention.Pruner.Tick's fail-closed rule) — so this is no longer a cold
// theoretical gap, it is an outage waiting for a crash at exactly the wrong
// moment. Bootstrap must heal it on the next boot rather than require manual
// repair.
func TestBootstrapRepairsAMissingRetentionPolicyOnReboot(t *testing.T) {
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)

	cfg := Config{InitAdminEmail: "admin@example.com", InitAdminPass: "test-pass-12345"}
	if err := SelfHostedBootstrap(ctx, meta, cfg); err != nil {
		t.Fatalf("first boot: %v", err)
	}

	// Simulate the crash window: "self" exists, but its retention_policies
	// row never landed (or was lost).
	if _, err := db.SQL().ExecContext(ctx, `DELETE FROM retention_policies WHERE org_id = ?`, "self"); err != nil {
		t.Fatalf("delete retention_policies: %v", err)
	}
	if _, err := meta.GetRetentionPolicy(ctx, "self"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("precondition: GetRetentionPolicy(self) = %v, want ErrNotFound", err)
	}

	// SelfHostedBootstrap's early-return guard fires on this second boot
	// ("self" already exists) — it must still notice and repair the missing
	// policy before returning.
	if err := SelfHostedBootstrap(ctx, meta, cfg); err != nil {
		t.Fatalf("second boot (repair): %v", err)
	}

	if _, err := meta.GetRetentionPolicy(ctx, "self"); err != nil {
		t.Fatalf("GetRetentionPolicy(self) after repair boot: %v, want a policy", err)
	}
}

// TestBootstrapLeavesAnExistingRetentionPolicyAlone guards the other side of
// the same fix: an org whose policy was already customised away from the
// default must not have that choice silently overwritten on every later
// boot — only a genuinely missing policy is healed.
func TestBootstrapLeavesAnExistingRetentionPolicyAlone(t *testing.T) {
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)

	cfg := Config{InitAdminEmail: "admin@example.com", InitAdminPass: "test-pass-12345"}
	if err := SelfHostedBootstrap(ctx, meta, cfg); err != nil {
		t.Fatalf("first boot: %v", err)
	}

	custom := domain.DefaultSelfHosted("self", time.Now().UTC())
	custom.ErrorsDays = 999
	if err := meta.UpsertRetentionPolicy(ctx, &custom); err != nil {
		t.Fatalf("customise policy: %v", err)
	}

	if err := SelfHostedBootstrap(ctx, meta, cfg); err != nil {
		t.Fatalf("second boot: %v", err)
	}

	got, err := meta.GetRetentionPolicy(ctx, "self")
	if err != nil {
		t.Fatalf("GetRetentionPolicy(self): %v", err)
	}
	if got.ErrorsDays != 999 {
		t.Fatalf("ErrorsDays = %d, want 999 — the existing customised policy must not be overwritten", got.ErrorsDays)
	}
}

// The first admin password must not be the .env.example placeholder nor
// shorter than 12 characters; a later boot with a weak value still starts,
// because the value is no longer used once the account exists.
func TestBootstrapRefusesWeakInitialPassword(t *testing.T) {
	ctx := context.Background()
	for _, pass := range []string{"change-this-before-you-start", "short-pw-11"} {
		db, err := sqlstore.Open(ctx, ":memory:")
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		meta := sqlstore.NewMetaStore(db)
		err = SelfHostedBootstrap(ctx, meta, Config{InitAdminEmail: "admin@example.com", InitAdminPass: pass})
		if err == nil || !strings.Contains(err.Error(), "INIT_ADMIN_PASSWORD") {
			t.Errorf("password %q: err = %v, want a refusal naming INIT_ADMIN_PASSWORD", pass, err)
		}
		if _, gerr := meta.GetUserByEmail(ctx, "admin@example.com"); !errors.Is(gerr, domain.ErrNotFound) {
			t.Errorf("password %q: an admin was created anyway (%v)", pass, gerr)
		}
		db.Close()
	}

	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)
	if err := SelfHostedBootstrap(ctx, meta, Config{InitAdminEmail: "admin@example.com", InitAdminPass: "twelve-chars"}); err != nil {
		t.Fatalf("12-character password: %v", err)
	}
	if err := SelfHostedBootstrap(ctx, meta, Config{InitAdminEmail: "admin@example.com", InitAdminPass: "change-this-before-you-start"}); err != nil {
		t.Fatalf("later boot with the placeholder must still start: %v", err)
	}
}

// A refused first password must leave nothing behind: the next boot, with a
// valid password, is still the first boot and creates the admin. (The check
// once ran after the org was created, so the retry saw an existing org, took
// the later-boot path and left an install with no account at all.)
func TestBootstrapRetriesAfterARefusedPassword(t *testing.T) {
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)
	if err := SelfHostedBootstrap(ctx, meta, Config{InitAdminEmail: "admin@example.com", InitAdminPass: "change-this-before-you-start"}); err == nil {
		t.Fatal("placeholder password accepted")
	}
	if err := SelfHostedBootstrap(ctx, meta, Config{InitAdminEmail: "admin@example.com", InitAdminPass: "a-real-password"}); err != nil {
		t.Fatalf("retry with a valid password: %v", err)
	}
	if _, err := meta.GetUserByEmail(ctx, "admin@example.com"); err != nil {
		t.Fatalf("no admin after the retry: %v", err)
	}
}
