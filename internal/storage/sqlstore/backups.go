// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"sort"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// BackupStore is the SQLite implementation of domain.BackupStore.
type BackupStore struct {
	db *DB
}

func NewBackupStore(db *DB) *BackupStore { return &BackupStore{db: db} }

func (s *BackupStore) IngestReport(ctx context.Context, r *domain.BackupReport) (*domain.BackupReport, error) {
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var prev string
	row := tx.QueryRowContext(ctx,
		`SELECT row_hash FROM backup_reports
		 WHERE org_id = ? AND project_id = ? AND source = ?
		 ORDER BY id DESC LIMIT 1`,
		string(r.OrgID), string(r.ProjectID), r.Source)
	switch err := row.Scan(&prev); err {
	case nil, sql.ErrNoRows:
	default:
		return nil, err
	}
	r.PrevHash = prev
	r.Timestamp = r.Timestamp.UTC()
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC()
	}
	r.RowHash = hashBackupRow(r)
	res, err := tx.ExecContext(ctx,
		`INSERT INTO backup_reports
		 (org_id, project_id, source, format, body, size_bytes, ts, prev_hash, row_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(r.OrgID), string(r.ProjectID), r.Source, r.Format, r.Body,
		nullableInt64(r.SizeBytes), r.Timestamp.Format(timeFmt), r.PrevHash, r.RowHash)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	r.ID = id
	return r, tx.Commit()
}

// hashBackupRow computes sha256(prev || ":" || ts || ":" || size_bytes || ":" || body).
func hashBackupRow(r *domain.BackupReport) string {
	h := sha256.New()
	h.Write([]byte(r.PrevHash))
	h.Write([]byte(":"))
	h.Write([]byte(r.Timestamp.UTC().Format(timeFmt)))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(r.SizeBytes, 10)))
	h.Write([]byte(":"))
	h.Write([]byte(r.Body))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *BackupStore) ListReports(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time, limit int) ([]domain.BackupReport, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	args := []any{string(orgID), string(projectID)}
	q := `SELECT id, org_id, project_id, source, format, body, COALESCE(size_bytes, 0), ts, prev_hash, row_hash
	      FROM backup_reports WHERE org_id = ? AND project_id = ?`
	if !since.IsZero() {
		q += " AND ts >= ?"
		args = append(args, since.UTC().Format(timeFmt))
	}
	if !until.IsZero() {
		q += " AND ts < ?"
		args = append(args, until.UTC().Format(timeFmt))
	}
	q += " ORDER BY ts DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.SQL().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBackupRows(rows)
}

func (s *BackupStore) ListReportsForSource(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, source string, since, until time.Time) ([]domain.BackupReport, error) {
	args := []any{string(orgID), string(projectID), source}
	q := `SELECT id, org_id, project_id, source, format, body, COALESCE(size_bytes, 0), ts, prev_hash, row_hash
	      FROM backup_reports
	      WHERE org_id = ? AND project_id = ? AND source = ?`
	if !since.IsZero() {
		q += " AND ts >= ?"
		args = append(args, since.UTC().Format(timeFmt))
	}
	if !until.IsZero() {
		q += " AND ts < ?"
		args = append(args, until.UTC().Format(timeFmt))
	}
	q += " ORDER BY id ASC" // ASC so chain verification can walk in order
	rows, err := s.db.SQL().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanBackupRows(rows)
}

func scanBackupRows(rows *sql.Rows) ([]domain.BackupReport, error) {
	var out []domain.BackupReport
	for rows.Next() {
		var (
			r     domain.BackupReport
			tsStr string
		)
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.Source, &r.Format,
			&r.Body, &r.SizeBytes, &tsStr, &r.PrevHash, &r.RowHash); err != nil {
			return nil, err
		}
		r.Timestamp, _ = parseTime(tsStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *BackupStore) ReplaceInventory(ctx context.Context, snap *domain.BackupInventorySnapshot, at time.Time) error {
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM backup_inventory WHERE org_id = ? AND project_id = ? AND source = ?`,
		string(snap.OrgID), string(snap.ProjectID), snap.Source); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO backup_inventory (org_id, project_id, source, name, size_bytes, modified_ts, ingested_ts)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	atStr := at.UTC().Format(timeFmt)
	for _, it := range snap.Items {
		if _, err := stmt.ExecContext(ctx,
			string(snap.OrgID), string(snap.ProjectID), snap.Source,
			it.Name, it.SizeBytes, it.ModifiedAt.UTC().Format(timeFmt), atStr); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *BackupStore) ListInventory(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, source string) ([]domain.BackupInventoryItem, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT name, size_bytes, modified_ts FROM backup_inventory
		 WHERE org_id = ? AND project_id = ? AND source = ?
		 ORDER BY modified_ts DESC`,
		string(orgID), string(projectID), source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.BackupInventoryItem
	for rows.Next() {
		var (
			it    domain.BackupInventoryItem
			tsStr string
		)
		if err := rows.Scan(&it.Name, &it.SizeBytes, &tsStr); err != nil {
			return nil, err
		}
		it.ModifiedAt, _ = parseTime(tsStr)
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *BackupStore) UpsertSchedule(ctx context.Context, sc *domain.BackupSchedule) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO backup_schedules (org_id, project_id, source, expected_every, grace_window)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(org_id, project_id, source) DO UPDATE SET
		   expected_every = excluded.expected_every,
		   grace_window   = excluded.grace_window`,
		string(sc.OrgID), string(sc.ProjectID), sc.Source,
		int64(sc.ExpectedEvery.Seconds()), int64(sc.GraceWindow.Seconds()))
	return err
}

func (s *BackupStore) DeleteSchedule(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, source string) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`DELETE FROM backup_schedules WHERE org_id = ? AND project_id = ? AND source = ?`,
		string(orgID), string(projectID), source)
	return err
}

func (s *BackupStore) ListSchedules(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.BackupSchedule, error) {
	return s.listSchedules(ctx, `WHERE org_id = ? AND project_id = ? ORDER BY source`,
		string(orgID), string(projectID))
}

func (s *BackupStore) listSchedules(ctx context.Context, where string, args ...any) ([]domain.BackupSchedule, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT org_id, project_id, source, expected_every, grace_window FROM backup_schedules `+where,
		args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.BackupSchedule
	for rows.Next() {
		var (
			sc    domain.BackupSchedule
			every int64
			grace int64
		)
		if err := rows.Scan(&sc.OrgID, &sc.ProjectID, &sc.Source, &every, &grace); err != nil {
			return nil, err
		}
		sc.ExpectedEvery = time.Duration(every) * time.Second
		sc.GraceWindow = time.Duration(grace) * time.Second
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *BackupStore) SummariseSources(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, now time.Time) ([]domain.BackupSourceSummary, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT source, MAX(ts), COALESCE(MAX(size_bytes), 0), COUNT(*)
		 FROM backup_reports
		 WHERE org_id = ? AND project_id = ?
		 GROUP BY source`,
		string(orgID), string(projectID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bySource := map[string]*domain.BackupSourceSummary{}
	for rows.Next() {
		var (
			src     string
			lastStr string
			size    int64
			count   int
		)
		if err := rows.Scan(&src, &lastStr, &size, &count); err != nil {
			return nil, err
		}
		t, _ := parseTime(lastStr)
		bySource[src] = &domain.BackupSourceSummary{
			Source:        src,
			LastReportAt:  &t,
			LastSizeBytes: size,
			ReportCount:   count,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Layer schedules in.
	scheds, err := s.ListSchedules(ctx, orgID, projectID)
	if err != nil {
		return nil, err
	}
	for i := range scheds {
		sc := scheds[i]
		s, ok := bySource[sc.Source]
		if !ok {
			s = &domain.BackupSourceSummary{Source: sc.Source}
			bySource[sc.Source] = s
		}
		s.Schedule = &sc
		if s.LastReportAt != nil {
			s.IsLate = now.Sub(*s.LastReportAt) > sc.ExpectedEvery+sc.GraceWindow
		} else {
			s.IsLate = true
		}
	}
	// Inventory aggregates.
	invRows, err := s.db.SQL().QueryContext(ctx,
		`SELECT source, COUNT(*), COALESCE(SUM(size_bytes), 0),
		        MIN(modified_ts), MAX(modified_ts)
		 FROM backup_inventory
		 WHERE org_id = ? AND project_id = ?
		 GROUP BY source`,
		string(orgID), string(projectID))
	if err != nil {
		return nil, err
	}
	defer invRows.Close()
	for invRows.Next() {
		var (
			src    string
			cnt    int
			sum    int64
			oldest sql.NullString
			newest sql.NullString
		)
		if err := invRows.Scan(&src, &cnt, &sum, &oldest, &newest); err != nil {
			return nil, err
		}
		s, ok := bySource[src]
		if !ok {
			s = &domain.BackupSourceSummary{Source: src}
			bySource[src] = s
		}
		s.InventoryCount = cnt
		s.InventoryBytes = sum
		if oldest.Valid {
			t, _ := parseTime(oldest.String)
			s.OldestInventory = &t
		}
		if newest.Valid {
			t, _ := parseTime(newest.String)
			s.NewestInventory = &t
		}
	}
	if err := invRows.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.BackupSourceSummary, 0, len(bySource))
	for _, s := range bySource {
		out = append(out, *s)
	}
	return out, nil
}

func (s *BackupStore) ListLateBackups(ctx context.Context, orgID domain.OrgID, now time.Time) ([]domain.LateBackup, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT s.org_id, s.project_id, s.source, s.expected_every, s.grace_window,
		        (SELECT MAX(ts) FROM backup_reports r
		         WHERE r.org_id = s.org_id AND r.project_id = s.project_id AND r.source = s.source)
		 FROM backup_schedules s
		 WHERE s.org_id = ?`, string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.LateBackup
	for rows.Next() {
		var (
			lb      domain.LateBackup
			every   int64
			grace   int64
			lastStr sql.NullString
		)
		if err := rows.Scan(&lb.OrgID, &lb.ProjectID, &lb.Source, &every, &grace, &lastStr); err != nil {
			return nil, err
		}
		lb.ExpectedEvery = time.Duration(every) * time.Second
		lb.GraceWindow = time.Duration(grace) * time.Second
		var last time.Time
		if lastStr.Valid {
			last, _ = parseTime(lastStr.String)
			lb.LastReportAt = &last
		}
		threshold := lb.ExpectedEvery + lb.GraceWindow
		isLate := lb.LastReportAt == nil || now.Sub(*lb.LastReportAt) > threshold
		if isLate {
			out = append(out, lb)
		}
	}
	return out, rows.Err()
}

func nullableInt64(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// backupShrinkRatio is the fraction of the recent median below which a backup
// counts as shrunk, and backupShrinkHistory is how many reports back we look.
//
// Deliberately constants rather than a per-source setting. A configurable
// minimum size is the obvious feature and the wrong one: every source needs a
// different number, nobody maintains them, and the ones that matter are the
// sources nobody remembered to configure. A ratio against the source's own
// recent history needs no setup and works the day a source is created.
const (
	backupShrinkRatio   = 0.5
	backupShrinkHistory = 6
	// backupShrinkMinPriors is how many earlier reports must exist before the
	// comparison means anything. A source on its second run has no norm yet.
	backupShrinkMinPriors = 3
)

// ListShrunkBackups returns every backup source whose newest sized report is
// below backupShrinkRatio of the median of its preceding reports.
func (s *BackupStore) ListShrunkBackups(ctx context.Context, orgID domain.OrgID) ([]domain.ShrunkBackup, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT org_id, project_id, source, size_bytes, ts FROM (
			SELECT org_id, project_id, source, size_bytes, ts,
			       ROW_NUMBER() OVER (
			           PARTITION BY org_id, project_id, source ORDER BY ts DESC
			       ) AS rn
			FROM backup_reports
			WHERE org_id = ? AND size_bytes IS NOT NULL AND size_bytes > 0
		)
		WHERE rn <= ?
		ORDER BY org_id, project_id, source, ts DESC`, string(orgID), backupShrinkHistory)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct {
		org, project, source string
	}
	type series struct {
		sizes  []int64
		newest time.Time
	}
	bySource := map[key]*series{}
	var order []key
	for rows.Next() {
		var k key
		var size int64
		var tsStr string
		if err := rows.Scan(&k.org, &k.project, &k.source, &size, &tsStr); err != nil {
			return nil, err
		}
		sr, ok := bySource[k]
		if !ok {
			sr = &series{}
			bySource[k] = sr
			order = append(order, k)
			if t, err := parseTime(tsStr); err == nil {
				sr.newest = t
			}
		}
		sr.sizes = append(sr.sizes, size)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []domain.ShrunkBackup
	for _, k := range order {
		sr := bySource[k]
		if len(sr.sizes) < backupShrinkMinPriors+1 {
			continue
		}
		latest := sr.sizes[0]
		med := medianInt64(append([]int64(nil), sr.sizes[1:]...))
		if med <= 0 || float64(latest) >= float64(med)*backupShrinkRatio {
			continue
		}
		out = append(out, domain.ShrunkBackup{
			OrgID:       domain.OrgID(k.org),
			ProjectID:   domain.ProjectID(k.project),
			Source:      k.source,
			LatestBytes: latest,
			MedianBytes: med,
			At:          sr.newest,
		})
	}
	return out, nil
}

// medianInt64 sorts in place and returns the middle value (lower middle for an
// even count).
func medianInt64(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	return v[(len(v)-1)/2]
}

// Compile-time proof that this backend satisfies the port. Every store in the
// package carries one: it is what turns "we added a method to the interface"
// into a build failure in every backend rather than a runtime surprise in one.
var _ domain.BackupStore = (*BackupStore)(nil)
