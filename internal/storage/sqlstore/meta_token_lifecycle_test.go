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

func TestIngestTokenRevokeAndList(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)
	if err := s.CreateProject(ctx, &domain.Project{
		ID: "p_1", OrgID: "org_1", Slug: "web", Name: "Web", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	t1 := &domain.IngestToken{ID: "tok_a", OrgID: "org_1", ProjectID: "p_1", Token: "secret_a", CreatedAt: time.Now()}
	t2 := &domain.IngestToken{ID: "tok_b", OrgID: "org_1", ProjectID: "p_1", Token: "secret_b", CreatedAt: time.Now().Add(time.Second)}
	if err := s.CreateIngestToken(ctx, t1); err != nil {
		t.Fatalf("create t1: %v", err)
	}
	if err := s.CreateIngestToken(ctx, t2); err != nil {
		t.Fatalf("create t2: %v", err)
	}

	all, err := s.ListIngestTokens(ctx, "org_1", "p_1")
	if err != nil {
		t.Fatalf("ListIngestTokens: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("want 2 tokens, got %d", len(all))
	}

	// Revoke t1.
	if err := s.RevokeIngestToken(ctx, "org_1", "tok_a"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// LookupIngestToken filters revoked tokens.
	if _, err := s.LookupIngestToken(ctx, "secret_a"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoked token should not be found via Lookup, got %v", err)
	}
	// Active lookup still works for t2.
	if _, err := s.LookupIngestToken(ctx, "secret_b"); err != nil {
		t.Fatalf("active token lookup: %v", err)
	}
	// ListIngestTokens returns both (sorted: active first, revoked after).
	all, _ = s.ListIngestTokens(ctx, "org_1", "p_1")
	if len(all) != 2 {
		t.Fatalf("List should still return revoked too, got %d", len(all))
	}
	if all[0].RevokedAt != nil {
		t.Fatalf("active token should be first, got revoked: %+v", all[0])
	}
}
