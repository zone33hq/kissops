// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// RecordInstanceEvents writes a batch of the server's own warnings and errors
// in one transaction (I5–I7): each event either merges into the newest row
// with the same site and message whose last_at is within the coalescing
// window, or becomes a new row; then the table is trimmed to the newest
// InstanceEventsKeep rows and nothing older than InstanceEventsMaxAge.
func (s *MetaStore) RecordInstanceEvents(ctx context.Context, evs []domain.InstanceEvent, now time.Time) error {
	// Unscoped by design — instance-wide: the server's own log, not a tenant's.
	tx, err := s.db.Sys().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("RecordInstanceEvents begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, e := range evs {
		at := e.At.UTC()
		var id string
		err := tx.QueryRowContext(ctx, `
			SELECT id FROM instance_events
			 WHERE site = ? AND msg = ? AND last_at >= ?
			 ORDER BY last_at DESC LIMIT 1`,
			e.Site, e.Msg, at.Add(-domain.InstanceEventsCoalesce).Format(timeFmt)).Scan(&id)
		switch {
		case err == nil:
			// A batch can be processed out of order (concurrent goroutines
			// feeding the same writer), so a later call can see a newer
			// occurrence before an older one in the same coalescing window.
			// last_at only moves forward and at only moves back, so the
			// merged row always spans [earliest, latest] regardless of
			// arrival order. timeFmt is fixed-width TEXT, so string
			// comparison is chronological on both SQLite and Postgres.
			ts := at.Format(timeFmt)
			if _, err := tx.ExecContext(ctx, `
				UPDATE instance_events
				   SET repeats = repeats + 1,
				       last_at = CASE WHEN ? > last_at THEN ? ELSE last_at END,
				       at      = CASE WHEN ? < at      THEN ? ELSE at      END
				 WHERE id = ?`,
				ts, ts, ts, ts, id); err != nil {
				return fmt.Errorf("RecordInstanceEvents merge: %w", err)
			}
		case errors.Is(err, sql.ErrNoRows):
			attrs, _ := json.Marshal(e.Attrs)
			if e.Attrs == nil {
				attrs = []byte("{}")
			}
			id, err := newInstanceEventID()
			if err != nil {
				return fmt.Errorf("RecordInstanceEvents id: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO instance_events (id, at, last_at, level, site, msg, attrs, repeats)
				VALUES (?, ?, ?, ?, ?, ?, ?, 1)`,
				id, at.Format(timeFmt), at.Format(timeFmt),
				e.Level, e.Site, e.Msg, string(attrs)); err != nil {
				return fmt.Errorf("RecordInstanceEvents insert: %w", err)
			}
		default:
			return fmt.Errorf("RecordInstanceEvents lookup: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM instance_events
		 WHERE last_at < ?
		    OR id NOT IN (SELECT id FROM instance_events ORDER BY last_at DESC LIMIT ?)`,
		now.UTC().Add(-domain.InstanceEventsMaxAge).Format(timeFmt), domain.InstanceEventsKeep); err != nil {
		return fmt.Errorf("RecordInstanceEvents trim: %w", err)
	}
	return tx.Commit()
}

// ListInstanceEvents returns the instance error log, newest first. level ""
// means every level; otherwise an exact match ("ERROR", "WARN").
func (s *MetaStore) ListInstanceEvents(ctx context.Context, now time.Time, level string) ([]domain.InstanceEvent, error) {
	// Unscoped by design — instance-wide: the server's own log, not a tenant's.
	q := `SELECT id, at, last_at, level, site, msg, attrs, repeats
	        FROM instance_events
	       WHERE last_at >= ?`
	args := []any{now.UTC().Add(-domain.InstanceEventsMaxAge).Format(timeFmt)}
	if level != "" {
		q += ` AND level = ?`
		args = append(args, level)
	}
	q += ` ORDER BY last_at DESC LIMIT ?`
	args = append(args, domain.InstanceEventsKeep)

	rows, err := s.db.Sys().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("ListInstanceEvents: %w", err)
	}
	defer rows.Close()
	var out []domain.InstanceEvent
	for rows.Next() {
		var e domain.InstanceEvent
		var at, last, attrs string
		if err := rows.Scan(&e.ID, &at, &last, &e.Level, &e.Site, &e.Msg, &attrs, &e.Repeats); err != nil {
			return nil, fmt.Errorf("ListInstanceEvents scan: %w", err)
		}
		if e.At, err = parseTime(at); err != nil {
			return nil, fmt.Errorf("ListInstanceEvents at %q: %w", at, err)
		}
		if e.LastAt, err = parseTime(last); err != nil {
			return nil, fmt.Errorf("ListInstanceEvents last_at %q: %w", last, err)
		}
		_ = json.Unmarshal([]byte(attrs), &e.Attrs)
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountInstanceErrorsSince counts error rows whose latest occurrence is after
// since and inside the 30-day window. It backs the nav badge (I15), so it
// runs on every page an operator loads; idx_instance_events_level covers it.
func (s *MetaStore) CountInstanceErrorsSince(ctx context.Context, since, now time.Time) (int, error) {
	// Unscoped by design — instance-wide: the server's own log, not a tenant's.
	floor := now.UTC().Add(-domain.InstanceEventsMaxAge)
	if since.After(floor) {
		floor = since.UTC()
	}
	var n int
	err := s.db.Sys().QueryRowContext(ctx, `
		SELECT count(*) FROM instance_events WHERE level = 'ERROR' AND last_at > ?`,
		floor.Format(timeFmt)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("CountInstanceErrorsSince: %w", err)
	}
	return n, nil
}

func newInstanceEventID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ie_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}
