// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/zone33hq/kissops/internal/domain"
)

// ErrCannotScopeManager is returned when a caller tries to restrict an owner or
// an admin to a subset of projects. They administer the org, so scoping one is
// a footgun: it locks them out of the settings they are responsible for.
var ErrCannotScopeManager = errors.New("owners and admins cannot be scoped to projects")

// GetMemberProjectScope returns the project ids a member is restricted to.
// An empty slice means unrestricted — the member sees every project in the org.
func (s *MetaStore) GetMemberProjectScope(ctx context.Context, orgID domain.OrgID, userID domain.UserID) ([]domain.ProjectID, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT project_id FROM membership_projects WHERE org_id = ? AND user_id = ? ORDER BY project_id`,
		string(orgID), string(userID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProjectID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, domain.ProjectID(id))
	}
	return out, rows.Err()
}

// SetMemberProjectScope replaces a member's scope. An empty or nil list clears
// it, restoring full org access.
//
// Rejects owners and admins outright rather than trusting the UI to hide the
// control — the invariant is worth more at the store than in a template.
func (s *MetaStore) SetMemberProjectScope(ctx context.Context, orgID domain.OrgID, userID domain.UserID, projectIDs []domain.ProjectID) error {
	var role string
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT role FROM memberships WHERE org_id = ? AND user_id = ?`,
		string(orgID), string(userID)).Scan(&role)
	if err != nil {
		return fmt.Errorf("lookup membership: %w", err)
	}
	if domain.IsOrgManager(role) && len(projectIDs) > 0 {
		return ErrCannotScopeManager
	}

	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM membership_projects WHERE org_id = ? AND user_id = ?`,
		string(orgID), string(userID)); err != nil {
		return err
	}
	for _, pid := range projectIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO membership_projects (org_id, user_id, project_id) VALUES (?, ?, ?)`,
			string(orgID), string(userID), string(pid)); err != nil {
			return fmt.Errorf("scope %s: %w", pid, err)
		}
	}
	return tx.Commit()
}
