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

func TestRenameUserEmail(t *testing.T) {
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	meta := sqlstore.NewMetaStore(db)

	// Two users — alice will be renamed; bob is a "collision target" for
	// the uniqueness check.
	if err := meta.CreateUser(ctx, &domain.User{
		ID: "u_alice", Email: "alice@old.example", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := meta.CreateUser(ctx, &domain.User{
		ID: "u_bob", Email: "bob@example.com", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("happy path", func(t *testing.T) {
		if err := RenameUserEmail(ctx, meta, "alice@old.example", "alice@new.example"); err != nil {
			t.Fatalf("rename: %v", err)
		}
		u, err := meta.GetUserByEmail(ctx, "alice@new.example")
		if err != nil || u == nil || u.ID != "u_alice" {
			t.Errorf("after rename: lookup new email returned %+v err=%v", u, err)
		}
		if _, err := meta.GetUserByEmail(ctx, "alice@old.example"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("old email still resolves: %v", err)
		}
	})

	t.Run("idempotent re-run", func(t *testing.T) {
		// Same call again — old email gone, new email already set.
		if err := RenameUserEmail(ctx, meta, "alice@old.example", "alice@new.example"); err != nil {
			t.Fatalf("idempotent rename: %v", err)
		}
	})

	t.Run("collision with another user", func(t *testing.T) {
		err := RenameUserEmail(ctx, meta, "alice@new.example", "bob@example.com")
		if err == nil {
			t.Fatal("expected collision error, got nil")
		}
		if !strings.Contains(err.Error(), "already taken") {
			t.Errorf("error message lost: %v", err)
		}
	})

	t.Run("case-insensitive normalisation", func(t *testing.T) {
		if err := RenameUserEmail(ctx, meta, "  ALICE@New.Example ", "ALICE@FINAL.com"); err != nil {
			t.Fatalf("normalised rename: %v", err)
		}
		u, _ := meta.GetUserByEmail(ctx, "alice@final.com")
		if u == nil || u.ID != "u_alice" {
			t.Errorf("normalised final lookup: %+v", u)
		}
	})

	t.Run("noop when source missing and target also missing", func(t *testing.T) {
		err := RenameUserEmail(ctx, meta, "nobody@here.example", "ghost@here.example")
		if err == nil || !strings.Contains(err.Error(), "no user") {
			t.Errorf("expected 'no user' error, got %v", err)
		}
	})

	t.Run("invalid target email", func(t *testing.T) {
		err := RenameUserEmail(ctx, meta, "alice@final.com", "not an email")
		if err == nil || !strings.Contains(err.Error(), "invalid target") {
			t.Errorf("expected invalid-target error, got %v", err)
		}
	})
}
