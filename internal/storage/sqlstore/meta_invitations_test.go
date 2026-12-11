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

// mustUser creates a user with the given id/email and fails the test on error.
func mustUser(t *testing.T, s *MetaStore, id domain.UserID, email string) {
	t.Helper()
	if err := s.CreateUser(context.Background(), &domain.User{
		ID:        id,
		Email:     email,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateUser %s: %v", id, err)
	}
}

func TestInvitationLifecycle(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	mustOrg(t, s)
	mustUser(t, s, "u_inviter", "inviter@example.com")
	mustUser(t, s, "u_invitee", "invitee@example.com")

	inv := &domain.Invitation{
		ID:        "inv_1",
		OrgID:     "org_1",
		Email:     "invitee@example.com",
		Role:      "responder",
		Token:     "tok_invite_abc",
		InvitedBy: "u_inviter",
		CreatedAt: now,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	if err := s.CreateInvitation(ctx, inv); err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}

	// LookupInvitationByToken returns the invitation.
	got, err := s.LookupInvitationByToken(ctx, "tok_invite_abc")
	if err != nil {
		t.Fatalf("LookupInvitationByToken: %v", err)
	}
	if got == nil || got.ID != "inv_1" {
		t.Fatalf("unexpected invitation: %+v", got)
	}
	if got.AcceptedAt != nil {
		t.Fatalf("AcceptedAt should be nil before accept, got %v", got.AcceptedAt)
	}

	// ListPendingInvitations returns 1.
	pending, err := s.ListPendingInvitations(ctx, "org_1")
	if err != nil {
		t.Fatalf("ListPendingInvitations: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != "inv_1" {
		t.Fatalf("expected 1 pending invitation, got %+v", pending)
	}

	// AcceptInvitation creates a Membership row.
	acceptedAt := now.Add(time.Hour)
	if err := s.AcceptInvitation(ctx, "tok_invite_abc", "u_invitee", acceptedAt); err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}

	// Verify membership was created.
	memberships, err := s.ListMembershipsForUser(ctx, "u_invitee")
	if err != nil {
		t.Fatalf("ListMembershipsForUser: %v", err)
	}
	if len(memberships) != 1 {
		t.Fatalf("expected 1 membership, got %d: %+v", len(memberships), memberships)
	}
	if memberships[0].OrgID != "org_1" || memberships[0].Role != "responder" || memberships[0].Source != "invitation" {
		t.Fatalf("unexpected membership: %+v", memberships[0])
	}

	// LookupInvitationByToken still returns the invitation, now with accepted_at set.
	got2, err := s.LookupInvitationByToken(ctx, "tok_invite_abc")
	if err != nil {
		t.Fatalf("LookupInvitationByToken after accept: %v", err)
	}
	if got2.AcceptedAt == nil {
		t.Fatalf("expected AcceptedAt to be set after accept")
	}
	if got2.AcceptedBy == nil || *got2.AcceptedBy != "u_invitee" {
		t.Fatalf("unexpected AcceptedBy: %v", got2.AcceptedBy)
	}
}

func TestRevokeInvitation_DropsFromPending(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	mustOrg(t, s)
	mustUser(t, s, "u_inviter", "inviter@example.com")

	inv := &domain.Invitation{
		ID:        "inv_2",
		OrgID:     "org_1",
		Email:     "someone@example.com",
		Role:      "viewer",
		Token:     "tok_revoke_xyz",
		InvitedBy: "u_inviter",
		CreatedAt: now,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	if err := s.CreateInvitation(ctx, inv); err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}

	// Revoke the invitation.
	if err := s.RevokeInvitation(ctx, "org_1", "inv_2", now.Add(time.Hour)); err != nil {
		t.Fatalf("RevokeInvitation: %v", err)
	}

	// ListPendingInvitations returns 0.
	pending, err := s.ListPendingInvitations(ctx, "org_1")
	if err != nil {
		t.Fatalf("ListPendingInvitations: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending invitations after revoke, got %d", len(pending))
	}

	// AcceptInvitation on revoked token returns ErrNotFound.
	mustUser(t, s, "u_late", "late@example.com")
	err = s.AcceptInvitation(ctx, "tok_revoke_xyz", "u_late", now.Add(2*time.Hour))
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on revoked invitation, got %v", err)
	}
}

func TestAcceptInvitation_DoubleAcceptReturnsErrNotFound(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	mustOrg(t, s)
	mustUser(t, s, "u_inviter", "inviter@example.com")
	mustUser(t, s, "u_invitee", "invitee@example.com")

	inv := &domain.Invitation{
		ID:        "inv_3",
		OrgID:     "org_1",
		Email:     "invitee@example.com",
		Role:      "admin",
		Token:     "tok_double_aaa",
		InvitedBy: "u_inviter",
		CreatedAt: now,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	if err := s.CreateInvitation(ctx, inv); err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}

	// First accept succeeds.
	if err := s.AcceptInvitation(ctx, "tok_double_aaa", "u_invitee", now.Add(time.Hour)); err != nil {
		t.Fatalf("first AcceptInvitation: %v", err)
	}

	// Second accept returns ErrNotFound.
	err := s.AcceptInvitation(ctx, "tok_double_aaa", "u_invitee", now.Add(2*time.Hour))
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on double accept, got %v", err)
	}
}

func TestMagicLinkConsume_ReplayDenied(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	ml := &domain.MagicLink{
		Token:     "ml_tok_1",
		Email:     "user@example.com",
		CreatedAt: now,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	if err := s.CreateMagicLink(ctx, ml); err != nil {
		t.Fatalf("CreateMagicLink: %v", err)
	}

	// First consume succeeds.
	got, err := s.ConsumeMagicLink(ctx, "ml_tok_1", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("first ConsumeMagicLink: %v", err)
	}
	if got == nil || got.Token != "ml_tok_1" {
		t.Fatalf("unexpected magic link: %+v", got)
	}
	if got.ConsumedAt == nil {
		t.Fatalf("expected ConsumedAt to be set after consume")
	}

	// Second consume returns ErrNotFound (replay denied).
	got2, err := s.ConsumeMagicLink(ctx, "ml_tok_1", now.Add(2*time.Minute))
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on replay, got err=%v got=%+v", err, got2)
	}
	if got2 != nil {
		t.Fatalf("expected nil return on replay, got %+v", got2)
	}
}

func TestMagicLinkConsume_Expired(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	ml := &domain.MagicLink{
		Token:     "ml_tok_expired",
		Email:     "user@example.com",
		CreatedAt: now.Add(-20 * time.Minute),
		ExpiresAt: now.Add(-1 * time.Minute), // already expired
	}
	if err := s.CreateMagicLink(ctx, ml); err != nil {
		t.Fatalf("CreateMagicLink: %v", err)
	}

	got, err := s.ConsumeMagicLink(ctx, "ml_tok_expired", now)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for expired magic link, got err=%v got=%+v", err, got)
	}
}

func TestPendingInvitations_DoesNotIncludeExpired(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	mustOrg(t, s)
	mustUser(t, s, "u_inviter", "inviter@example.com")

	inv := &domain.Invitation{
		ID:        "inv_expired",
		OrgID:     "org_1",
		Email:     "latecoming@example.com",
		Role:      "viewer",
		Token:     "tok_expired_invite",
		InvitedBy: "u_inviter",
		CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-1 * time.Hour), // already expired
	}
	if err := s.CreateInvitation(ctx, inv); err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}

	pending, err := s.ListPendingInvitations(ctx, "org_1")
	if err != nil {
		t.Fatalf("ListPendingInvitations: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending invitations for expired, got %d: %+v", len(pending), pending)
	}
}
