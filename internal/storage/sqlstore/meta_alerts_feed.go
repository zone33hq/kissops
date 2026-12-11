// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// feedLimit bounds a feed query. The desktop-popup poll asks for 20.
func feedLimit(limit int) int {
	if limit <= 0 || limit > 100 {
		return 20
	}
	return limit
}

// ListAlertsOpenedSince returns the org's alerts that are still open and were
// opened at or after since, newest first. It backs the desktop-popup feed's
// "all" mode. The open set is small and idx_alerts_org_status covers it.
func (m *MetaStore) ListAlertsOpenedSince(ctx context.Context, orgID domain.OrgID, since time.Time, limit int) ([]domain.Alert, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+alertColumns+` FROM alerts
		  WHERE org_id = ? AND status = 'open' AND opened_at >= ?
		  ORDER BY opened_at DESC, id DESC LIMIT ?`,
		string(orgID), since.UTC().Format(timeFmt), feedLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Alert
	for rows.Next() {
		a, err := scanAlertRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// ListTimelineForUserSince returns the timeline entries that target userID,
// of the given kinds, created at or after since, newest first. It backs the
// feed's "mine" mode: an entry is created when the escalator pages the user
// or someone assigns them, which can be long after the alert opened.
// idx_alert_timeline_target(target_user_id, created_at) serves it.
func (m *MetaStore) ListTimelineForUserSince(ctx context.Context, orgID domain.OrgID, userID domain.UserID, kinds []string, since time.Time, limit int) ([]domain.AlertTimelineEntry, error) {
	if len(kinds) == 0 {
		return nil, nil
	}
	args := []any{string(orgID), string(userID), since.UTC().Format(timeFmt)}
	placeholders := make([]string, len(kinds))
	for i, k := range kinds {
		placeholders[i] = "?"
		args = append(args, k)
	}
	args = append(args, feedLimit(limit))
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id, alert_id, org_id, kind, actor_user_id, target_user_id, body, created_at
		   FROM alert_timeline
		  WHERE org_id = ? AND target_user_id = ? AND created_at >= ?
		    AND kind IN (`+strings.Join(placeholders, ",")+`)
		  ORDER BY created_at DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AlertTimelineEntry
	for rows.Next() {
		var (
			e             domain.AlertTimelineEntry
			actor, target *string
			createdAt     string
		)
		if err := rows.Scan(&e.ID, &e.AlertID, &e.OrgID, &e.Kind, &actor, &target, &e.Body, &createdAt); err != nil {
			return nil, err
		}
		if actor != nil && *actor != "" {
			u := domain.UserID(*actor)
			e.ActorID = &u
		}
		if target != nil && *target != "" {
			u := domain.UserID(*target)
			e.TargetID = &u
		}
		e.CreatedAt, _ = parseTime(createdAt)
		out = append(out, e)
	}
	return out, rows.Err()
}
