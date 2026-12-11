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

func TestAPIKeyRoundTrip(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	plaintext := "kops_secret_value_123"
	key := &domain.APIKey{
		ID:        "ak_1",
		OrgID:     "org_1",
		Name:      "ci",
		Prefix:    "kops_sec",
		Hash:      domain.HashAPIKey(plaintext),
		CreatedAt: now,
	}
	if err := s.CreateAPIKey(ctx, key); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	// Lookup by hash resolves the org.
	got, err := s.LookupAPIKeyByHash(ctx, domain.HashAPIKey(plaintext))
	if err != nil {
		t.Fatalf("LookupAPIKeyByHash: %v", err)
	}
	if got.OrgID != "org_1" || got.Name != "ci" {
		t.Fatalf("unexpected key: %+v", got)
	}

	// Wrong token does not resolve.
	if _, err := s.LookupAPIKeyByHash(ctx, domain.HashAPIKey("kops_wrong")); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong token, got %v", err)
	}

	// List returns the active key.
	keys, err := s.ListAPIKeys(ctx, "org_1")
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListAPIKeys: %v len=%d", err, len(keys))
	}

	// Touch stamps last_used_at.
	if err := s.TouchAPIKey(ctx, "org_1", "ak_1", now.Add(time.Minute)); err != nil {
		t.Fatalf("TouchAPIKey: %v", err)
	}
	got, _ = s.LookupAPIKeyByHash(ctx, domain.HashAPIKey(plaintext))
	if got.LastUsedAt == nil {
		t.Fatalf("expected LastUsedAt to be set after Touch")
	}

	// Revoke removes it from lookup + list.
	if err := s.RevokeAPIKey(ctx, "org_1", "ak_1", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if _, err := s.LookupAPIKeyByHash(ctx, domain.HashAPIKey(plaintext)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after revoke, got %v", err)
	}
	keys, _ = s.ListAPIKeys(ctx, "org_1")
	if len(keys) != 0 {
		t.Fatalf("expected 0 active keys after revoke, got %d", len(keys))
	}
}
