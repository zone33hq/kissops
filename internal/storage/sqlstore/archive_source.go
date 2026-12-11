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

// StreamLogsForHour runs one ordered query for the hour and hands each row to
// fn. The cursor is held for the duration of the callback loop, which writes
// to a local temp file and never touches the network.
func (s *EventStore) StreamLogsForHour(ctx context.Context, p domain.HourPartition, fn func(domain.LogEvent) error) error {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT ts, level, source, raw FROM logs
        WHERE org_id = ? AND project_id = ? AND category = ? AND ts >= ? AND ts < ?
        ORDER BY ts ASC`,
		string(p.OrgID), string(p.ProjectID), p.Category,
		p.Start().Format(timeFmt), p.End().Format(timeFmt))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e := domain.LogEvent{OrgID: p.OrgID, ProjectID: p.ProjectID, Category: p.Category}
		var (
			tsStr string
			src   *string
			raw   []byte
		)
		if err := rows.Scan(&tsStr, &e.Level, &src, &raw); err != nil {
			return err
		}
		e.Timestamp, _ = parseTime(tsStr)
		if src != nil {
			e.Source = *src
		}
		e.Raw = raw
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// NextLogAtQuery is a seek on idx_logs_recent: equality on its three leading
// columns and a range on ts, first row only. Exported for the Postgres plan
// test (internal/storage/postgres/archive_conformance_test.go), which is in
// package postgres_test and cannot see an unexported sqlstore identifier —
// this keeps that test's EXPLAIN on the exact text this file runs, instead
// of a copy that can drift out of sync with it.
const NextLogAtQuery = `SELECT ts FROM logs
        WHERE org_id = ? AND project_id = ? AND category = ? AND ts >= ?
        ORDER BY ts ASC LIMIT 1`

func (s *EventStore) NextLogAt(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, category string, at time.Time) (time.Time, bool, error) {
	var ts string
	err := s.db.SQL().QueryRowContext(ctx, NextLogAtQuery,
		string(orgID), string(projectID), category, at.UTC().Format(timeFmt)).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	t, err := parseTime(ts)
	if err != nil {
		return time.Time{}, false, err
	}
	return t, true, nil
}

var _ domain.LogArchiveSource = (*EventStore)(nil)
