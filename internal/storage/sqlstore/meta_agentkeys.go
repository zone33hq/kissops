// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

const agentKeyColumns = `id, org_id, name, prefix, hash, project_ids, signals, access, privacy,
	created_by, created_at, expires_at, last_used_at, revoked_at, revoked_by, revoke_reason`

// CreateAgentKey stores a key built by domain.NewAgentKey.
func (s *MetaStore) CreateAgentKey(ctx context.Context, k *domain.AgentKey) error {
	projects, err := json.Marshal(k.Grant.ProjectIDs)
	if err != nil {
		return fmt.Errorf("CreateAgentKey: %w", err)
	}
	signals, err := json.Marshal(k.Grant.Signals)
	if err != nil {
		return fmt.Errorf("CreateAgentKey: %w", err)
	}
	_, err = s.db.SQL().ExecContext(ctx,
		`INSERT INTO agent_keys(`+agentKeyColumns+`)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, '')`,
		string(k.ID), string(k.OrgID), k.Name, k.Prefix, k.Hash, string(projects), string(signals),
		string(k.Grant.Access), string(k.Grant.Privacy), string(k.CreatedBy),
		k.CreatedAt.UTC().Format(timeFmt), k.ExpiresAt.UTC().Format(timeFmt))
	if err != nil {
		return fmt.Errorf("CreateAgentKey: %w", err)
	}
	return nil
}

// GetAgentKey returns one key of the org, revoked or not.
func (s *MetaStore) GetAgentKey(ctx context.Context, orgID domain.OrgID, id domain.AgentKeyID) (*domain.AgentKey, error) {
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT `+agentKeyColumns+` FROM agent_keys WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return scanAgentKey(row)
}

// LookupAgentKeyByHash resolves a presented token to its key and the
// creator's live rights: role from memberships, project scope from
// membership_projects. A revoked key, an expired key and a key whose creator
// has no membership in the org all come back as ErrNotFound.
func (s *MetaStore) LookupAgentKeyByHash(ctx context.Context, hash string, now time.Time) (*domain.AgentPrincipal, error) {
	// Unscoped by design — pre-auth: the key hash is what yields the org.
	row := s.db.Sys().QueryRowContext(ctx,
		`SELECT k.id, k.org_id, k.name, k.prefix, k.hash, k.project_ids, k.signals, k.access, k.privacy,
		        k.created_by, k.created_at, k.expires_at, k.last_used_at, k.revoked_at, k.revoked_by, k.revoke_reason,
		        m.role, u.email
		   FROM agent_keys k
		   JOIN memberships m ON m.org_id = k.org_id AND m.user_id = k.created_by
		   JOIN users u ON u.id = k.created_by
		  WHERE k.hash = ? AND k.revoked_at IS NULL AND k.expires_at > ?`,
		hash, now.UTC().Format(timeFmt))
	p := &domain.AgentPrincipal{}
	k, err := scanAgentKeyWith(row, &p.Creator.Role, &p.CreatorEmail)
	if err != nil {
		return nil, err
	}
	p.Key = *k

	// Unscoped by design — pre-auth: still resolving the credential.
	rows, err := s.db.Sys().QueryContext(ctx,
		`SELECT project_id FROM membership_projects WHERE org_id = ? AND user_id = ? ORDER BY project_id`,
		string(k.OrgID), string(k.CreatedBy))
	if err != nil {
		return nil, fmt.Errorf("LookupAgentKeyByHash scope: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		p.Creator.ProjectIDs = append(p.Creator.ProjectIDs, domain.ProjectID(id))
	}
	return p, rows.Err()
}

// TouchAgentKey stamps last_used_at. The middleware calls it at most once a
// minute per key.
func (s *MetaStore) TouchAgentKey(ctx context.Context, orgID domain.OrgID, id domain.AgentKeyID, at time.Time) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE agent_keys SET last_used_at = ? WHERE org_id = ? AND id = ?`,
		at.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// RevokeAgentKey revokes a live key. Revoking an already revoked key changes
// nothing.
func (s *MetaStore) RevokeAgentKey(ctx context.Context, orgID domain.OrgID, id domain.AgentKeyID, by domain.UserID, reason string, at time.Time) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE agent_keys SET revoked_at = ?, revoked_by = ?, revoke_reason = ?
		 WHERE org_id = ? AND id = ? AND revoked_at IS NULL`,
		at.UTC().Format(timeFmt), string(by), reason, string(orgID), string(id))
	if err != nil {
		return fmt.Errorf("RevokeAgentKey: %w", err)
	}
	return nil
}

func scanAgentKey(row scanRow) (*domain.AgentKey, error) {
	return scanAgentKeyWith(row)
}

// scanAgentKeyWith scans agentKeyColumns followed by extra destinations.
func scanAgentKeyWith(row scanRow, extra ...any) (*domain.AgentKey, error) {
	var (
		k                               domain.AgentKey
		projects, signals, access, priv string
		createdStr, expiresStr          string
		lastUsed, revoked, revokedBy    sql.NullString
	)
	dest := append([]any{&k.ID, &k.OrgID, &k.Name, &k.Prefix, &k.Hash, &projects, &signals, &access, &priv,
		&k.CreatedBy, &createdStr, &expiresStr, &lastUsed, &revoked, &revokedBy, &k.RevokeReason}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, mapErr(err)
	}
	if err := json.Unmarshal([]byte(projects), &k.Grant.ProjectIDs); err != nil {
		return nil, fmt.Errorf("agent key %s project_ids: %w", k.ID, err)
	}
	if err := json.Unmarshal([]byte(signals), &k.Grant.Signals); err != nil {
		return nil, fmt.Errorf("agent key %s signals: %w", k.ID, err)
	}
	k.Grant.Access = domain.AgentAccess(access)
	k.Grant.Privacy = domain.AgentPrivacy(priv)
	var err error
	if k.CreatedAt, err = parseTime(createdStr); err != nil {
		return nil, err
	}
	if k.ExpiresAt, err = parseTime(expiresStr); err != nil {
		return nil, err
	}
	if k.LastUsedAt, err = nullTimeToPtr(lastUsed); err != nil {
		return nil, err
	}
	if k.RevokedAt, err = nullTimeToPtr(revoked); err != nil {
		return nil, err
	}
	if revokedBy.Valid {
		u := domain.UserID(revokedBy.String)
		k.RevokedBy = &u
	}
	return &k, nil
}

// ListAgentKeys returns the org's keys, revoked and expired included, newest
// first. createdBy, when set, keeps one member's keys.
func (s *MetaStore) ListAgentKeys(ctx context.Context, orgID domain.OrgID, createdBy domain.UserID) ([]domain.AgentKey, error) {
	query := `SELECT ` + agentKeyColumns + ` FROM agent_keys WHERE org_id = ?`
	args := []any{string(orgID)}
	if createdBy != "" {
		query += ` AND created_by = ?`
		args = append(args, string(createdBy))
	}
	rows, err := s.db.SQL().QueryContext(ctx, query+` ORDER BY created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("ListAgentKeys: %w", err)
	}
	defer rows.Close()
	var out []domain.AgentKey
	for rows.Next() {
		k, err := scanAgentKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}
