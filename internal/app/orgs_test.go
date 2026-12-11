// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"
	"testing"

	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

func TestGuardCreateOrg(t *testing.T) {
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)

	if err := GuardCreateOrg(ctx, meta, "self_hosted"); err != nil {
		t.Fatalf("fresh store: got %v, want nil (no org yet)", err)
	}

	if err := SelfHostedBootstrap(ctx, meta, Config{
		InitAdminEmail: "admin@example.com", InitAdminPass: "test-pass-12345",
	}); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	if err := GuardCreateOrg(ctx, meta, "self_hosted"); !errors.Is(err, ErrSelfHostedSingleOrg) {
		t.Fatalf("after bootstrap: got %v, want ErrSelfHostedSingleOrg", err)
	}
	if err := GuardCreateOrg(ctx, meta, "saas"); err != nil {
		t.Fatalf("saas never refuses: got %v, want nil", err)
	}
}
