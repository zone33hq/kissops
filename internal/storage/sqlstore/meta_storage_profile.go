// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// InsertStorageProfile writes one scan (header + table rows) in a single tx, so
// a partial scan can never be read back as a complete one.
func (s *MetaStore) InsertStorageProfile(ctx context.Context, p *domain.StorageProfile) error {
	// Unscoped by design — instance-wide: describes the database file, not a tenant.
	if p == nil {
		return errors.New("InsertStorageProfile: nil profile")
	}
	tx, err := s.db.Sys().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("InsertStorageProfile begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Errorf("InsertStorageProfile id: %w", err)
	}
	runID := "sp_" + base64.RawURLEncoding.EncodeToString(b[:])

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO storage_profile_runs
		  (id, captured_at, engine, total_bytes, reclaimable_bytes)
		VALUES (?, ?, ?, ?, ?)`,
		runID, p.CapturedAt.UTC().Format(timeFmt), p.Engine,
		p.TotalBytes, p.ReclaimableBytes); err != nil {
		return fmt.Errorf("InsertStorageProfile run: %w", err)
	}

	for _, tp := range p.Tables {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO storage_profile_tables
			  (run_id, table_name, row_count, data_bytes, index_bytes)
			VALUES (?, ?, ?, ?, ?)`,
			runID, tp.Table, tp.RowCount, tp.DataBytes, tp.IndexBytes); err != nil {
			return fmt.Errorf("InsertStorageProfile table %s: %w", tp.Table, err)
		}
	}
	return tx.Commit()
}

// LatestStorageProfile returns the most recent scan, or (nil, nil) when none
// has run yet — a fresh instance renders /usage without a storage section
// rather than erroring.
func (s *MetaStore) LatestStorageProfile(ctx context.Context) (*domain.StorageProfile, error) {
	// Unscoped by design — instance-wide: describes the database file, not a tenant.
	var (
		runID string
		at    string
		p     domain.StorageProfile
	)
	err := s.db.Sys().QueryRowContext(ctx, `
		SELECT id, captured_at, engine, total_bytes, reclaimable_bytes
		  FROM storage_profile_runs
		 ORDER BY captured_at DESC
		 LIMIT 1`).Scan(&runID, &at, &p.Engine, &p.TotalBytes, &p.ReclaimableBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("LatestStorageProfile: %w", err)
	}
	ts, err := parseTime(at)
	if err != nil {
		return nil, fmt.Errorf("LatestStorageProfile parse %q: %w", at, err)
	}
	p.CapturedAt = ts

	rows, err := s.db.Sys().QueryContext(ctx, `
		SELECT table_name, row_count, data_bytes, index_bytes
		  FROM storage_profile_tables
		 WHERE run_id = ?
		 ORDER BY (data_bytes + index_bytes) DESC, table_name`, runID)
	if err != nil {
		return nil, fmt.Errorf("LatestStorageProfile tables: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var tp domain.TableProfile
		if err := rows.Scan(&tp.Table, &tp.RowCount, &tp.DataBytes, &tp.IndexBytes); err != nil {
			return nil, fmt.Errorf("LatestStorageProfile scan: %w", err)
		}
		p.Tables = append(p.Tables, tp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &p, nil
}

// PruneStorageProfiles deletes runs captured before the cutoff. Table rows go
// with them via ON DELETE CASCADE.
func (s *MetaStore) PruneStorageProfiles(ctx context.Context, before time.Time) (int64, error) {
	// Unscoped by design — instance-wide: diagnostics on fixed 90-day retention.
	res, err := s.db.Sys().ExecContext(ctx,
		`DELETE FROM storage_profile_runs WHERE captured_at < ?`,
		before.UTC().Format(timeFmt))
	if err != nil {
		return 0, fmt.Errorf("PruneStorageProfiles: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
