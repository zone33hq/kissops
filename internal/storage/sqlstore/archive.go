// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

const archiveDestColumns = `org_id, project_id, provider, endpoint, region, bucket, prefix, categories,
    access_key, secret_key_enc, path_style, sse, enabled,
    last_test_at, last_test_error, last_verify_at, verify_json,
    last_success_at, last_error, consecutive_failures, created_at, updated_at`

func scanArchiveDest(scan func(...any) error) (*domain.ArchiveDest, error) {
	d := &domain.ArchiveDest{}
	var (
		cats                              string
		pathStyle, enabled, failures      int
		lastTest, lastVerify, lastSuccess sql.NullString
		createdAt, updatedAt              string
	)
	err := scan(&d.OrgID, &d.ProjectID, &d.Provider, &d.Endpoint, &d.Region, &d.Bucket, &d.Prefix, &cats,
		&d.AccessKey, &d.SecretKeyEnc, &pathStyle, &d.SSE, &enabled,
		&lastTest, &d.LastTestError, &lastVerify, &d.VerifyJSON,
		&lastSuccess, &d.LastError, &failures, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if cats != "" {
		d.Categories = strings.Split(cats, ",")
	}
	d.PathStyle = pathStyle == 1
	d.Enabled = enabled == 1
	d.ConsecutiveFailures = failures
	d.LastTestAt = nullTime(lastTest)
	d.LastVerifyAt = nullTime(lastVerify)
	d.LastSuccessAt = nullTime(lastSuccess)
	d.CreatedAt, _ = parseTime(createdAt)
	d.UpdatedAt, _ = parseTime(updatedAt)
	return d, nil
}

func nullTime(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := parseTime(s.String)
	if err != nil {
		return nil
	}
	return &t
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (m *MetaStore) GetArchiveDest(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (*domain.ArchiveDest, error) {
	row := m.db.SQL().QueryRowContext(ctx,
		`SELECT `+archiveDestColumns+` FROM archive_destinations WHERE org_id = ? AND project_id = ?`,
		string(orgID), string(projectID))
	return scanArchiveDest(row.Scan)
}

// ListArchiveDests is instance-wide: every enabled row on the instance, for an
// operator-level view of where logs are going. The tiering worker does not use
// it — it resolves each (org, project) destination on its own, inside that
// org's scope.
func (m *MetaStore) ListArchiveDests(ctx context.Context) ([]domain.ArchiveDest, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT `+archiveDestColumns+` FROM archive_destinations WHERE enabled = 1 ORDER BY org_id, project_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ArchiveDest
	for rows.Next() {
		d, err := scanArchiveDest(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (m *MetaStore) UpsertArchiveDest(ctx context.Context, d *domain.ArchiveDest) error {
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = d.CreatedAt
	}
	_, err := m.db.SQL().ExecContext(ctx, `
        INSERT INTO archive_destinations (`+archiveDestColumns+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', NULL, '', NULL, '', 0, ?, ?)
        ON CONFLICT(org_id, project_id) DO UPDATE SET
            provider = excluded.provider, endpoint = excluded.endpoint, region = excluded.region,
            bucket = excluded.bucket, prefix = excluded.prefix, categories = excluded.categories,
            access_key = excluded.access_key, secret_key_enc = excluded.secret_key_enc,
            path_style = excluded.path_style, sse = excluded.sse, enabled = excluded.enabled,
            updated_at = excluded.updated_at`,
		string(d.OrgID), string(d.ProjectID), d.Provider, d.Endpoint, d.Region, d.Bucket, d.Prefix,
		strings.Join(d.Categories, ","), d.AccessKey, d.SecretKeyEnc, boolInt(d.PathStyle), d.SSE, boolInt(d.Enabled),
		d.CreatedAt.UTC().Format(timeFmt), d.UpdatedAt.UTC().Format(timeFmt))
	return err
}

func (m *MetaStore) RecordArchiveTest(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, at time.Time, cause error) error {
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE archive_destinations SET last_test_at = ?, last_test_error = ? WHERE org_id = ? AND project_id = ?`,
		at.UTC().Format(timeFmt), msg, string(orgID), string(projectID))
	return err
}

func (m *MetaStore) RecordArchiveVerify(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, at time.Time, resultJSON string) error {
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE archive_destinations SET last_verify_at = ?, verify_json = ? WHERE org_id = ? AND project_id = ?`,
		at.UTC().Format(timeFmt), resultJSON, string(orgID), string(projectID))
	return err
}

func (m *MetaStore) RecordArchiveHealth(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, at time.Time, cause error) error {
	if cause == nil {
		_, err := m.db.SQL().ExecContext(ctx,
			`UPDATE archive_destinations SET last_success_at = ?, last_error = '', consecutive_failures = 0 WHERE org_id = ? AND project_id = ?`,
			at.UTC().Format(timeFmt), string(orgID), string(projectID))
		return err
	}
	_, err := m.db.SQL().ExecContext(ctx,
		`UPDATE archive_destinations SET last_error = ?, consecutive_failures = consecutive_failures + 1 WHERE org_id = ? AND project_id = ?`,
		cause.Error(), string(orgID), string(projectID))
	return err
}

// --- manifest ---

const archiveObjectColumns = `org_id, project_id, category, day, hour, bucket, object_key, format,
    row_count, size_bytes, sha256, prev_sha256, min_ts, max_ts, written_at`

func scanArchiveObject(scan func(...any) error) (*domain.ArchiveObject, error) {
	o := &domain.ArchiveObject{}
	var day, minTS, maxTS, writtenAt string
	err := scan(&o.OrgID, &o.ProjectID, &o.Category, &day, &o.Hour, &o.Bucket, &o.ObjectKey, &o.Format,
		&o.RowCount, &o.SizeBytes, &o.SHA256, &o.PrevSHA256, &minTS, &maxTS, &writtenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o.Day, _ = time.ParseInLocation("2006-01-02", day, time.UTC)
	o.MinTS, _ = parseTime(minTS)
	o.MaxTS, _ = parseTime(maxTS)
	o.WrittenAt, _ = parseTime(writtenAt)
	return o, nil
}

// RecordArchiveObject inserts or replaces the row for one hour. Replacement
// is the crash-repair path: the same hour uploaded twice keeps the second
// upload's hash.
func (m *MetaStore) RecordArchiveObject(ctx context.Context, o *domain.ArchiveObject) error {
	_, err := m.db.SQL().ExecContext(ctx, `
        INSERT INTO log_archive_objects (`+archiveObjectColumns+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(org_id, project_id, category, day, hour) DO UPDATE SET
            bucket = excluded.bucket, object_key = excluded.object_key, format = excluded.format,
            row_count = excluded.row_count, size_bytes = excluded.size_bytes,
            sha256 = excluded.sha256, prev_sha256 = excluded.prev_sha256,
            min_ts = excluded.min_ts, max_ts = excluded.max_ts, written_at = excluded.written_at`,
		string(o.OrgID), string(o.ProjectID), o.Category, o.DayString(), o.Hour, o.Bucket, o.ObjectKey, o.Format,
		o.RowCount, o.SizeBytes, o.SHA256, o.PrevSHA256,
		o.MinTS.UTC().Format(timeFmt), o.MaxTS.UTC().Format(timeFmt), o.WrittenAt.UTC().Format(timeFmt))
	return err
}

// ListArchiveObjects returns objects whose [min_ts, max_ts] overlaps
// [Since, Until), newest hour first.
func (m *MetaStore) ListArchiveObjects(ctx context.Context, q domain.ArchiveQuery) ([]domain.ArchiveObject, error) {
	var sb strings.Builder
	sb.WriteString(`SELECT ` + archiveObjectColumns + ` FROM log_archive_objects WHERE org_id = ? AND project_id = ?`)
	args := []any{string(q.OrgID), string(q.ProjectID)}
	if q.Category != "" {
		sb.WriteString(" AND category = ?")
		args = append(args, q.Category)
	}
	if !q.Since.IsZero() {
		sb.WriteString(" AND max_ts >= ?")
		args = append(args, q.Since.UTC().Format(timeFmt))
	}
	if !q.Until.IsZero() {
		sb.WriteString(" AND min_ts < ?")
		args = append(args, q.Until.UTC().Format(timeFmt))
	}
	sb.WriteString(" ORDER BY day DESC, hour DESC, category")
	if q.Limit > 0 {
		sb.WriteString(" LIMIT ?")
		args = append(args, q.Limit)
	}
	rows, err := m.db.SQL().QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ArchiveObject
	for rows.Next() {
		o, err := scanArchiveObject(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

// LastArchiveObjectQuery is the chain-tail read: equality on the leading
// three columns of the (org_id, project_id, category, day, hour) primary
// key, newest first, first row only — a plain index scan on the PK whatever
// the manifest's size. Exported for the Postgres plan test
// (internal/storage/postgres/archive_conformance_test.go), same reason as
// NextLogAtQuery: that test is package postgres_test and cannot see an
// unexported sqlstore identifier, so without this the EXPLAIN there would
// run a copy that can drift out of sync with the real query.
const LastArchiveObjectQuery = `SELECT ` + archiveObjectColumns + ` FROM log_archive_objects
        WHERE org_id = ? AND project_id = ? AND category = ?
        ORDER BY day DESC, hour DESC LIMIT 1`

func (m *MetaStore) LastArchiveObject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, category string) (*domain.ArchiveObject, error) {
	row := m.db.SQL().QueryRowContext(ctx, LastArchiveObjectQuery, string(orgID), string(projectID), category)
	return scanArchiveObject(row.Scan)
}

func (m *MetaStore) ArchiveStats(ctx context.Context, orgID domain.OrgID) ([]domain.ArchiveProjectStats, error) {
	rows, err := m.db.SQL().QueryContext(ctx, `
        SELECT project_id, COUNT(*), COALESCE(SUM(size_bytes), 0), MIN(min_ts), MAX(min_ts)
        FROM log_archive_objects WHERE org_id = ? GROUP BY project_id ORDER BY project_id`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ArchiveProjectStats
	for rows.Next() {
		var s domain.ArchiveProjectStats
		var oldest, newest string
		if err := rows.Scan(&s.ProjectID, &s.Objects, &s.SizeBytes, &oldest, &newest); err != nil {
			return nil, err
		}
		o, _ := parseTime(oldest)
		n, _ := parseTime(newest)
		s.OldestHour = o.Truncate(time.Hour)
		s.NewestHour = n.Truncate(time.Hour)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (m *MetaStore) CountArchiveObjects(ctx context.Context, orgID domain.OrgID) (int64, error) {
	var n int64
	err := m.db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM log_archive_objects WHERE org_id = ?`, string(orgID)).Scan(&n)
	return n, err
}

// --- lease ---

// AcquireLease is one UPDATE ... WHERE that only succeeds when the lease is
// free, expired, or already ours, preceded by an INSERT OR IGNORE so the row
// exists. Both engines serialise the two statements on the row.
func (m *MetaStore) AcquireLease(ctx context.Context, name, holder string, ttl time.Duration, now time.Time) (bool, error) {
	nowS := now.UTC().Format(timeFmt)
	expS := now.UTC().Add(ttl).Format(timeFmt)
	prefix, suffix := m.db.Dialect().InsertIgnore("archive_lease")
	if _, err := m.db.SQL().ExecContext(ctx,
		prefix+` (name, holder, expires_at) VALUES (?, ?, ?)`+suffix, name, holder, expS); err != nil {
		return false, err
	}
	res, err := m.db.SQL().ExecContext(ctx,
		`UPDATE archive_lease SET holder = ?, expires_at = ? WHERE name = ? AND (holder = ? OR expires_at < ?)`,
		holder, expS, name, holder, nowS)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

var (
	_ domain.ArchiveDestStore = (*MetaStore)(nil)
	_ domain.ArchiveManifest  = (*MetaStore)(nil)
	_ domain.ArchiveLease     = (*MetaStore)(nil)
)
