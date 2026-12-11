// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// --- Rotations CRUD ---

func (m *MetaStore) CreateRotation(ctx context.Context, r *domain.Rotation) error {
	if err := validateRotation(r); err != nil {
		return err
	}
	if err := m.requireMembersInOrg(ctx, r.OrgID, r.UserIDs); err != nil {
		return err
	}
	userIDsJSON, _ := json.Marshal(r.UserIDs)
	_, err := m.db.SQL().ExecContext(ctx,
		`INSERT INTO rotations (id, org_id, name, cadence, handoff_day, handoff_time,
		   timezone, anchor_at, user_ids_json, created_at)
		   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(r.ID), string(r.OrgID), r.Name, r.Cadence, r.HandoffDay, r.HandoffTime,
		r.Timezone, r.AnchorAt.UTC().Format(timeFmt), userIDsJSON,
		r.CreatedAt.UTC().Format(timeFmt))
	return err
}

func (m *MetaStore) GetRotation(ctx context.Context, orgID domain.OrgID, id domain.RotationID) (*domain.Rotation, error) {
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT id, org_id, name, cadence, handoff_day, handoff_time, timezone,
		        anchor_at, user_ids_json, created_at
		   FROM rotations WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return scanRotation(row)
}

func (m *MetaStore) ListRotations(ctx context.Context, orgID domain.OrgID) ([]domain.Rotation, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, name, cadence, handoff_day, handoff_time, timezone,
		        anchor_at, user_ids_json, created_at
		   FROM rotations WHERE org_id = ? ORDER BY created_at DESC`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Rotation
	for rows.Next() {
		r, err := scanRotation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (m *MetaStore) UpdateRotation(ctx context.Context, r *domain.Rotation) error {
	if err := validateRotation(r); err != nil {
		return err
	}
	if err := m.requireMembersInOrg(ctx, r.OrgID, r.UserIDs); err != nil {
		return err
	}
	userIDsJSON, _ := json.Marshal(r.UserIDs)
	res, err := m.db.SQL().ExecContext(ctx,
		`UPDATE rotations SET name = ?, cadence = ?, handoff_day = ?, handoff_time = ?,
		   timezone = ?, anchor_at = ?, user_ids_json = ?
		   WHERE org_id = ? AND id = ?`,
		r.Name, r.Cadence, r.HandoffDay, r.HandoffTime,
		r.Timezone, r.AnchorAt.UTC().Format(timeFmt), userIDsJSON,
		string(r.OrgID), string(r.ID))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (m *MetaStore) DeleteRotation(ctx context.Context, orgID domain.OrgID, id domain.RotationID) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`DELETE FROM rotations WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	return err
}

// --- Resolver (override-aware) ---

func (m *MetaStore) ResolveOnCall(ctx context.Context, orgID domain.OrgID, rotationID domain.RotationID, offset int, at time.Time) (*domain.UserID, error) {
	// Override path: only applies to primary (offset 0). Most-recent
	// non-cancelled active override wins.
	if offset == 0 {
		row := m.db.SQL().QueryRowContext(ctx,
			`SELECT user_id FROM rotation_overrides
			   WHERE org_id = ? AND rotation_id = ?
			     AND starts_at <= ? AND ends_at > ?
			     AND cancelled_at IS NULL
			   ORDER BY created_at DESC LIMIT 1`,
			string(orgID), string(rotationID),
			at.UTC().Format(timeFmt), at.UTC().Format(timeFmt))
		var uid string
		err := row.Scan(&uid)
		if err == nil {
			u := domain.UserID(uid)
			return &u, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	// Fall through to rotation math.
	r, err := m.GetRotation(ctx, orgID, rotationID)
	if err != nil {
		return nil, err
	}
	idx := domain.ResolveOnCallIndex(r, offset, at)
	if idx < 0 || idx >= len(r.UserIDs) {
		return nil, nil
	}
	u := r.UserIDs[idx]
	return &u, nil
}

// --- Overrides ---

func (m *MetaStore) CreateRotationOverride(ctx context.Context, o *domain.RotationOverride) error {
	// Sanity: ends_at must be strictly after starts_at; both in the future-
	// or-now range (the handler enforces the 30-day ceiling).
	if !o.EndsAt.After(o.StartsAt) {
		return errors.New("rotation override: ends_at must be after starts_at")
	}
	// Tenant-scope the user: they must be in this org.
	if err := m.requireMembersInOrg(ctx, o.OrgID, []domain.UserID{o.UserID}); err != nil {
		return err
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`INSERT INTO rotation_overrides (id, rotation_id, org_id, user_id,
		   starts_at, ends_at, created_by, created_at)
		   VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		string(o.ID), string(o.RotationID), string(o.OrgID), string(o.UserID),
		o.StartsAt.UTC().Format(timeFmt), o.EndsAt.UTC().Format(timeFmt),
		string(o.CreatedBy), o.CreatedAt.UTC().Format(timeFmt))
	return err
}

func (m *MetaStore) ListActiveOverrides(ctx context.Context, orgID domain.OrgID, rotationID domain.RotationID, at time.Time) ([]domain.RotationOverride, error) {
	ts := at.UTC().Format(timeFmt)
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, rotation_id, org_id, user_id, starts_at, ends_at,
		        created_by, created_at, cancelled_at
		   FROM rotation_overrides
		   WHERE org_id = ? AND rotation_id = ?
		     AND starts_at <= ? AND ends_at > ?
		     AND cancelled_at IS NULL
		   ORDER BY created_at DESC`,
		string(orgID), string(rotationID), ts, ts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RotationOverride
	for rows.Next() {
		o, err := scanOverride(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

func (m *MetaStore) CancelRotationOverride(ctx context.Context, orgID domain.OrgID, id domain.RotationOverrideID, at time.Time) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE rotation_overrides SET cancelled_at = ?
		   WHERE org_id = ? AND id = ? AND cancelled_at IS NULL`,
		at.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// --- Member-removal sweep ---

// RemoveUserFromAllRotations strips userID from every rotation roster in
// orgID. Returns the affected rotation IDs so the caller can log
// meaningfully. Single transaction; idempotent.
func (m *MetaStore) RemoveUserFromAllRotations(ctx context.Context, orgID domain.OrgID, userID domain.UserID) ([]domain.RotationID, error) {
	tx, err := m.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx,
		`SELECT id, user_ids_json FROM rotations WHERE org_id = ?`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pending struct {
		id     domain.RotationID
		roster []domain.UserID
	}
	var toUpdate []pending
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var current []domain.UserID
		_ = json.Unmarshal(raw, &current)
		filtered := make([]domain.UserID, 0, len(current))
		removed := false
		for _, u := range current {
			if u == userID {
				removed = true
				continue
			}
			filtered = append(filtered, u)
		}
		if removed {
			toUpdate = append(toUpdate, pending{id: domain.RotationID(id), roster: filtered})
		}
	}
	rows.Close() // also deferred; closed early so the UPDATEs below can use the tx
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, p := range toUpdate {
		blob, _ := json.Marshal(p.roster)
		if _, err := tx.ExecContext(ctx,
			`UPDATE rotations SET user_ids_json = ? WHERE org_id = ? AND id = ?`,
			blob, string(orgID), string(p.id)); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	out := make([]domain.RotationID, 0, len(toUpdate))
	for _, p := range toUpdate {
		out = append(out, p.id)
	}
	return out, nil
}

// --- Helpers ---

func validateRotation(r *domain.Rotation) error {
	if r == nil {
		return errors.New("rotation: nil")
	}
	if r.ID == "" || r.OrgID == "" {
		return errors.New("rotation: id and org_id required")
	}
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("rotation: name required")
	}
	switch r.Cadence {
	case domain.RotationCadenceWeekly, domain.RotationCadenceDaily:
	default:
		return fmt.Errorf("rotation: unknown cadence %q", r.Cadence)
	}
	if _, err := time.LoadLocation(r.Timezone); err != nil {
		return fmt.Errorf("rotation: invalid timezone %q: %w", r.Timezone, err)
	}
	if len(r.UserIDs) == 0 {
		return errors.New("rotation: roster cannot be empty")
	}
	// Reject duplicate roster entries — the playlist model implies each
	// member appears once.
	seen := map[domain.UserID]struct{}{}
	for _, u := range r.UserIDs {
		if u == "" {
			return errors.New("rotation: roster contains empty user id")
		}
		if _, ok := seen[u]; ok {
			return fmt.Errorf("rotation: duplicate roster entry %q", u)
		}
		seen[u] = struct{}{}
	}
	return nil
}

// requireMembersInOrg verifies that every uid in `users` belongs to orgID.
// Returns ErrNotFound when at least one is not a member.
func (m *MetaStore) requireMembersInOrg(ctx context.Context, orgID domain.OrgID, users []domain.UserID) error {
	for _, u := range users {
		ok, err := m.IsOrgMember(ctx, orgID, u)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("rotation: user %s is not a member of org %s: %w", u, orgID, domain.ErrNotFound)
		}
	}
	return nil
}

func scanRotation(s scanner) (*domain.Rotation, error) {
	r := &domain.Rotation{}
	var anchorStr, createdStr string
	var userIDsJSON []byte
	err := s.Scan(&r.ID, &r.OrgID, &r.Name, &r.Cadence, &r.HandoffDay, &r.HandoffTime,
		&r.Timezone, &anchorStr, &userIDsJSON, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.AnchorAt, _ = parseTime(anchorStr)
	r.CreatedAt, _ = parseTime(createdStr)
	if len(userIDsJSON) > 0 {
		_ = json.Unmarshal(userIDsJSON, &r.UserIDs)
	}
	return r, nil
}

func scanOverride(s scanner) (*domain.RotationOverride, error) {
	o := &domain.RotationOverride{}
	var startsStr, endsStr, createdStr string
	var cancelledStr *string
	err := s.Scan(&o.ID, &o.RotationID, &o.OrgID, &o.UserID,
		&startsStr, &endsStr, &o.CreatedBy, &createdStr, &cancelledStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	o.StartsAt, _ = parseTime(startsStr)
	o.EndsAt, _ = parseTime(endsStr)
	o.CreatedAt, _ = parseTime(createdStr)
	if cancelledStr != nil {
		t, _ := parseTime(*cancelledStr)
		o.CancelledAt = &t
	}
	return o, nil
}
