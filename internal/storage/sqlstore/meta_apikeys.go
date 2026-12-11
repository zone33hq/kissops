// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func (s *MetaStore) CreateAPIKey(ctx context.Context, k *domain.APIKey) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO api_keys(id, org_id, name, prefix, hash, created_at, last_used_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)`,
		string(k.ID), string(k.OrgID), k.Name, k.Prefix, k.Hash,
		k.CreatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateAPIKey: %w", err)
	}
	return nil
}

func (s *MetaStore) LookupAPIKeyByHash(ctx context.Context, hash string) (*domain.APIKey, error) {
	// Unscoped by design — pre-auth: the key hash is what yields the org.
	row := s.db.Sys().QueryRowContext(ctx,
		`SELECT id, org_id, name, prefix, hash, created_at, last_used_at, revoked_at
		 FROM api_keys WHERE hash = ? AND revoked_at IS NULL`, hash)
	return scanAPIKey(row)
}

func (s *MetaStore) ListAPIKeys(ctx context.Context, orgID domain.OrgID) ([]domain.APIKey, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, name, prefix, hash, created_at, last_used_at, revoked_at
		 FROM api_keys WHERE org_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`,
		string(orgID))
	if err != nil {
		return nil, fmt.Errorf("ListAPIKeys: %w", err)
	}
	defer rows.Close()
	var out []domain.APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

func (s *MetaStore) RevokeAPIKey(ctx context.Context, orgID domain.OrgID, id domain.APIKeyID, at time.Time) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL`,
		at.UTC().Format(timeFmt), string(id), string(orgID))
	if err != nil {
		return fmt.Errorf("RevokeAPIKey: %w", err)
	}
	return nil
}

func (s *MetaStore) TouchAPIKey(ctx context.Context, orgID domain.OrgID, id domain.APIKeyID, at time.Time) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE api_keys SET last_used_at = ? WHERE org_id = ? AND id = ?`,
		at.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// scanRow is satisfied by both *sql.Row and *sql.Rows.
type scanRow interface {
	Scan(dest ...any) error
}

func scanAPIKey(row scanRow) (*domain.APIKey, error) {
	var k domain.APIKey
	var createdStr string
	var lastUsedNS, revokedNS sql.NullString
	if err := row.Scan(&k.ID, &k.OrgID, &k.Name, &k.Prefix, &k.Hash, &createdStr, &lastUsedNS, &revokedNS); err != nil {
		return nil, mapErr(err)
	}
	c, err := parseTime(createdStr)
	if err != nil {
		return nil, err
	}
	k.CreatedAt = c
	if k.LastUsedAt, err = nullTimeToPtr(lastUsedNS); err != nil {
		return nil, err
	}
	if k.RevokedAt, err = nullTimeToPtr(revokedNS); err != nil {
		return nil, err
	}
	return &k, nil
}
