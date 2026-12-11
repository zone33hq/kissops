// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// --- Invitations ---

func (m *MetaStore) CreateInvitation(ctx context.Context, i *domain.Invitation) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`INSERT INTO invitations
		   (id, org_id, email, role, token, invited_by, created_at, expires_at,
		    accepted_at, accepted_by, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)`,
		string(i.ID), string(i.OrgID), i.Email, i.Role, i.Token, string(i.InvitedBy),
		i.CreatedAt.UTC().Format(timeFmt),
		i.ExpiresAt.UTC().Format(timeFmt),
	)
	return err
}

func (m *MetaStore) GetInvitation(ctx context.Context, orgID domain.OrgID, id domain.InvitationID) (*domain.Invitation, error) {
	return scanInvitation(m.db.SQL().QueryRowContext(ctx,
		`SELECT id, org_id, email, role, token, invited_by,
		        created_at, expires_at, accepted_at, accepted_by, revoked_at
		   FROM invitations WHERE org_id = ? AND id = ?`, string(orgID), string(id)))
}

func (m *MetaStore) LookupInvitationByToken(ctx context.Context, token string) (*domain.Invitation, error) {
	// Unscoped by design — pre-auth: an invitee is not a member yet.
	return scanInvitation(m.db.Sys().QueryRowContext(ctx,
		`SELECT id, org_id, email, role, token, invited_by,
		        created_at, expires_at, accepted_at, accepted_by, revoked_at
		   FROM invitations WHERE token = ?`, token))
}

func (m *MetaStore) ListPendingInvitations(ctx context.Context, orgID domain.OrgID) ([]domain.Invitation, error) {
	now := time.Now().UTC().Format(timeFmt)
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, email, role, token, invited_by,
		        created_at, expires_at, accepted_at, accepted_by, revoked_at
		   FROM invitations
		  WHERE org_id = ?
		    AND accepted_at IS NULL
		    AND revoked_at IS NULL
		    AND expires_at > ?
		  ORDER BY created_at DESC`,
		string(orgID), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Invitation
	for rows.Next() {
		inv, err := scanInvitationRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	return out, rows.Err()
}

// AcceptInvitation is transactional: it marks the invitation accepted and
// inserts a membership row (INSERT OR IGNORE to tolerate duplicate members).
func (m *MetaStore) AcceptInvitation(ctx context.Context, token string, userID domain.UserID, at time.Time) error {
	// Unscoped by design — pre-auth: acceptance is what creates the membership.
	tx, err := m.db.Sys().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Load the invitation and assert it is still valid.
	inv, err := scanInvitation(tx.QueryRowContext(ctx,
		`SELECT id, org_id, email, role, token, invited_by,
		        created_at, expires_at, accepted_at, accepted_by, revoked_at
		   FROM invitations
		  WHERE token = ?
		    AND accepted_at IS NULL
		    AND revoked_at IS NULL
		    AND expires_at > ?`,
		token, at.UTC().Format(timeFmt)))
	if err != nil {
		return err // includes domain.ErrNotFound if no matching row
	}

	// 2. Atomically mark as accepted (guard against concurrent use).
	res, err := tx.ExecContext(ctx,
		`UPDATE invitations
		    SET accepted_at = ?, accepted_by = ?
		  WHERE token = ?
		    AND accepted_at IS NULL
		    AND revoked_at IS NULL`,
		at.UTC().Format(timeFmt), string(userID), token)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return domain.ErrNotFound
	}

	// 3. Insert membership. INSERT OR IGNORE keeps existing membership intact
	// when the user is already a member (idempotent for re-accepted invites).
	memPrefix, memSuffix := m.db.Dialect().InsertIgnore("memberships")
	_, err = tx.ExecContext(ctx,
		memPrefix+` (org_id, user_id, role, joined_at, source)
		 VALUES (?, ?, ?, ?, 'invitation')`+memSuffix,
		string(inv.OrgID), string(userID), inv.Role, at.UTC().Format(timeFmt))
	if err != nil {
		return err
	}

	return tx.Commit()
}

// RevokeInvitation cancels a pending invitation. It is a no-op if the
// invitation has already been accepted or revoked.
func (m *MetaStore) RevokeInvitation(ctx context.Context, orgID domain.OrgID, id domain.InvitationID, at time.Time) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE invitations
		    SET revoked_at = ?
		  WHERE org_id = ? AND id = ?
		    AND accepted_at IS NULL
		    AND revoked_at IS NULL`,
		at.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// --- Magic links ---

func (m *MetaStore) CreateMagicLink(ctx context.Context, ml *domain.MagicLink) error {
	// Unscoped by design — pre-auth: magic links are minted from an email address alone.
	var userID any
	if ml.UserID != nil {
		userID = string(*ml.UserID)
	}
	_, err := m.db.Sys().ExecContext(ctx,
		`INSERT INTO magic_links (token, email, user_id, created_at, expires_at, consumed_at)
		 VALUES (?, ?, ?, ?, ?, NULL)`,
		ml.Token, ml.Email, userID,
		ml.CreatedAt.UTC().Format(timeFmt),
		ml.ExpiresAt.UTC().Format(timeFmt),
	)
	return err
}

// ConsumeMagicLink atomically marks the magic link consumed and returns its
// full record (including user_id). Returns domain.ErrNotFound if the token is
// unknown, already consumed, or expired.
func (m *MetaStore) ConsumeMagicLink(ctx context.Context, token string, at time.Time) (*domain.MagicLink, error) {
	// Unscoped by design — pre-auth: the link token is the only credential.
	res, err := m.db.Sys().ExecContext(ctx,
		`UPDATE magic_links
		    SET consumed_at = ?
		  WHERE token = ?
		    AND consumed_at IS NULL
		    AND expires_at > ?`,
		at.UTC().Format(timeFmt), token, at.UTC().Format(timeFmt))
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected != 1 {
		return nil, domain.ErrNotFound
	}

	return scanMagicLink(m.db.Sys().QueryRowContext(ctx,
		`SELECT token, email, user_id, created_at, expires_at, consumed_at
		   FROM magic_links WHERE token = ?`, token))
}

// --- scan helpers ---

func scanInvitation(s scanner) (*domain.Invitation, error) {
	inv := &domain.Invitation{}
	var (
		createdAtStr, expiresAtStr string
		acceptedAt, acceptedBy     *string
		revokedAt                  *string
	)
	err := s.Scan(
		&inv.ID, &inv.OrgID, &inv.Email, &inv.Role, &inv.Token, &inv.InvitedBy,
		&createdAtStr, &expiresAtStr,
		&acceptedAt, &acceptedBy, &revokedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	inv.CreatedAt, _ = parseTime(createdAtStr)
	inv.ExpiresAt, _ = parseTime(expiresAtStr)
	if acceptedAt != nil {
		t, _ := parseTime(*acceptedAt)
		inv.AcceptedAt = &t
	}
	if acceptedBy != nil {
		u := domain.UserID(*acceptedBy)
		inv.AcceptedBy = &u
	}
	if revokedAt != nil {
		t, _ := parseTime(*revokedAt)
		inv.RevokedAt = &t
	}
	return inv, nil
}

func scanInvitationRows(rows *sql.Rows) (*domain.Invitation, error) {
	return scanInvitation(rows)
}

func scanMagicLink(s scanner) (*domain.MagicLink, error) {
	ml := &domain.MagicLink{}
	var (
		createdAtStr, expiresAtStr string
		userID                     *string
		consumedAt                 *string
	)
	err := s.Scan(
		&ml.Token, &ml.Email, &userID,
		&createdAtStr, &expiresAtStr, &consumedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ml.CreatedAt, _ = parseTime(createdAtStr)
	ml.ExpiresAt, _ = parseTime(expiresAtStr)
	if userID != nil {
		u := domain.UserID(*userID)
		ml.UserID = &u
	}
	if consumedAt != nil {
		t, _ := parseTime(*consumedAt)
		ml.ConsumedAt = &t
	}
	return ml, nil
}
