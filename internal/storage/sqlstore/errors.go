// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/grouping"
)

type EventStore struct {
	db *DB
}

func NewEventStore(db *DB) *EventStore { return &EventStore{db: db} }

// IngestError upserts the group row, then inserts the event. The event row's
// PRIMARY KEY (id) makes replays no-ops via INSERT OR IGNORE; the group
// update is conditional on the insert affecting a row.
func (s *EventStore) IngestError(ctx context.Context, e *domain.ErrorEvent) error {
	if e.GroupKey == "" {
		return fmt.Errorf("IngestError: GroupKey is empty (caller must set it via Hasher)")
	}

	stackJSON, err := json.Marshal(e.StackTrace)
	if err != nil {
		return fmt.Errorf("marshal frames: %w", err)
	}
	tagsJSON, _ := json.Marshal(e.Tags)
	extraJSON, _ := json.Marshal(e.Extra)

	var requestJSON, userJSON, breadcrumbsJSON []byte
	if e.Request != nil {
		requestJSON, _ = json.Marshal(e.Request)
	}
	if e.User != nil {
		userJSON, _ = json.Marshal(e.User)
	}
	if len(e.Breadcrumbs) > 0 {
		breadcrumbsJSON, _ = json.Marshal(e.Breadcrumbs)
	}

	title := groupTitle(e)
	culprit := grouping.Culprit(e)
	ts := e.Timestamp.UTC().Format(timeFmt)

	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Check if event already exists (idempotency). We do this before touching
	// the group to avoid incrementing counters on replay.
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_events WHERE id = ?`, e.ID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("check existing event: %w", err)
	}
	if exists > 0 {
		// Replay — event already present, group counters unchanged.
		return tx.Commit()
	}

	// Upsert the group row FIRST (error_events has a FK to error_groups).
	// event_count starts at 1 on first insert; subsequent inserts of new events
	// on the same group increment by 1. last_seen / first_seen expand to cover
	// the new event's timestamp.
	dl := s.db.Dialect()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO error_groups(org_id, project_id, group_key, title, culprit, platform, first_seen, last_seen, event_count, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'open')
		ON CONFLICT(org_id, project_id, group_key) DO UPDATE SET
			-- Qualified: inside DO UPDATE an unqualified name is ambiguous in
			-- Postgres, between the target row and excluded. SQLite accepts
			-- the bare form; the qualified one is correct on both.
			event_count = error_groups.event_count + 1,
			last_seen = `+dl.Greatest("error_groups.last_seen", "excluded.last_seen")+`,
			first_seen = `+dl.Least("error_groups.first_seen", "excluded.first_seen")+`,
			-- Refresh, where this used to keep the first-seen title forever.
			-- Now that titles are normalized every event in a group produces
			-- the same string, so this is a no-op for new groups and a
			-- self-heal for rows written before normalization existed. That is
			-- what makes a backfill migration unnecessary.
			title = excluded.title,
			culprit = excluded.culprit,
			platform = CASE WHEN excluded.platform = '' THEN error_groups.platform ELSE excluded.platform END`,
		string(e.OrgID), string(e.ProjectID), e.GroupKey, title, culprit, e.Platform, ts, ts,
	)
	if err != nil {
		return fmt.Errorf("upsert group: %w", err)
	}

	// Now insert the event (group row is guaranteed to exist).
	insPrefix, insSuffix := dl.InsertIgnore("error_events")
	_, err = tx.ExecContext(ctx,
		insPrefix+`
			(id, org_id, project_id, group_key, ts, level, platform, message,
			 exc_type, exc_value, stack_frames_json, tags_json, extra_json,
			 release, environment, server_name,
			 request_json, user_json, breadcrumbs_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`+insSuffix,
		e.ID, string(e.OrgID), string(e.ProjectID), e.GroupKey, ts,
		e.Level, e.Platform, e.Message, e.ExcType, e.ExcValue,
		stackJSON, tagsJSON, extraJSON,
		e.Release, e.Environment, e.ServerName,
		requestJSON, userJSON, breadcrumbsJSON,
	)
	if err != nil {
		return fmt.Errorf("insert event: %w", err)
	}
	return tx.Commit()
}

// groupTitle builds the human-readable label for a group.
//
// It normalizes the message rather than storing it raw. The raw first-seen
// message carried whatever ids that particular event happened to have —
// `KeyError: 'order 41e4ff44-… missing in shard 1'` — which made the list
// unreadable and made two genuinely distinct groups (same message, different
// stack) look like duplicates.
func groupTitle(e *domain.ErrorEvent) string {
	desc := grouping.TitleText(e.Message)
	if desc == "" {
		desc = grouping.TitleText(e.ExcValue)
	}
	switch {
	case e.ExcType == "" && desc == "":
		return "(unknown)"
	case e.ExcType == "":
		return desc
	case desc == "":
		return e.ExcType
	default:
		return e.ExcType + ": " + desc
	}
}

// errorGroupCols is the column list every group SELECT must use, kept in one
// place so adding a column means updating exactly one constant + scan helper.
const errorGroupCols = `org_id, project_id, group_key, title, culprit, first_seen, last_seen,
	event_count, status, assignee_user,
	snoozed_until, issue_url,
	alert_threshold, alert_window_minutes, alert_routing_key_id, platform`

// scanErrorGroup decodes one row produced by SELECT errorGroupCols.
func scanErrorGroup(sc interface{ Scan(...any) error }) (domain.ErrorGroup, error) {
	var g domain.ErrorGroup
	var firstStr, lastStr string
	var (
		assignee, snoozed, issueURL sql.NullString
		threshold, windowMin        sql.NullInt64
		routingKey                  sql.NullString
	)
	if err := sc.Scan(&g.OrgID, &g.ProjectID, &g.GroupKey, &g.Title, &g.Culprit,
		&firstStr, &lastStr, &g.EventCount, &g.Status, &assignee,
		&snoozed, &issueURL, &threshold, &windowMin, &routingKey, &g.Platform); err != nil {
		return g, err
	}
	t, err := parseTime(firstStr)
	if err != nil {
		return g, err
	}
	g.FirstSeen = t
	t, err = parseTime(lastStr)
	if err != nil {
		return g, err
	}
	g.LastSeen = t
	if assignee.Valid && assignee.String != "" {
		uid := domain.UserID(assignee.String)
		g.AssigneeUser = &uid
	}
	if snoozed.Valid && snoozed.String != "" {
		if su, err := parseTime(snoozed.String); err == nil {
			g.SnoozedUntil = &su
		}
	}
	if issueURL.Valid {
		g.IssueURL = issueURL.String
	}
	if threshold.Valid {
		n := int(threshold.Int64)
		g.AlertThreshold = &n
	}
	if windowMin.Valid {
		n := int(windowMin.Int64)
		g.AlertWindowMinutes = &n
	}
	if routingKey.Valid && routingKey.String != "" {
		rk := domain.RoutingKeyID(routingKey.String)
		g.AlertRoutingKeyID = &rk
	}
	return g, nil
}

func (s *EventStore) GetErrorGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string) (*domain.ErrorGroup, error) {
	row := s.db.SQL().QueryRowContext(ctx, `
		SELECT `+errorGroupCols+` FROM error_groups
		WHERE org_id = ? AND project_id = ? AND group_key = ?`,
		string(orgID), string(projectID), groupKey)
	g, err := scanErrorGroup(row)
	if err != nil {
		return nil, mapErr(err)
	}
	return &g, nil
}

// GetGroupByKey finds a group by key among projectIDs, one indexed lookup
// instead of scanning the org's groups. A group key is a hash of the
// normalized payload, so the same key can exist in two projects; the most
// recently seen one wins. No projects means no group.
func (s *EventStore) GetGroupByKey(ctx context.Context, orgID domain.OrgID, groupKey string, projectIDs []domain.ProjectID) (*domain.ErrorGroup, error) {
	if len(projectIDs) == 0 {
		return nil, domain.ErrNotFound
	}
	args := []any{string(orgID), groupKey}
	marks := make([]string, len(projectIDs))
	for i, p := range projectIDs {
		marks[i] = "?"
		args = append(args, string(p))
	}
	row := s.db.SQL().QueryRowContext(ctx, `
		SELECT `+errorGroupCols+` FROM error_groups
		WHERE org_id = ? AND group_key = ? AND project_id IN (`+strings.Join(marks, ", ")+`)
		ORDER BY last_seen DESC LIMIT 1`, args...)
	g, err := scanErrorGroup(row)
	if err != nil {
		return nil, mapErr(err)
	}
	return &g, nil
}

// BucketErrorsForGroups returns per-group time-bucketed event counts in
// [since, until) split into `buckets` equal-width buckets. Result map key is
// the group_key; missing/empty keys mean zero events for that group in the
// window. Used by the errors table to render a 24h sparkline per row.
func (s *EventStore) BucketErrorsForGroups(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, since, until time.Time, buckets int) (map[string][]uint32, error) {
	out := make(map[string][]uint32, len(groupKeys))
	if len(groupKeys) == 0 || buckets <= 0 {
		return out, nil
	}
	for _, k := range groupKeys {
		out[k] = make([]uint32, buckets)
	}
	bucketSec := int64(until.Sub(since).Seconds()) / int64(buckets)
	if bucketSec <= 0 {
		return out, nil
	}
	dl := s.db.Dialect()
	placeholders := make([]string, len(groupKeys))
	args := []any{string(orgID), string(projectID),
		since.UTC().Format(timeFmt), until.UTC().Format(timeFmt)}
	for i, k := range groupKeys {
		placeholders[i] = "?"
		args = append(args, k)
	}
	q := `SELECT group_key,
		CAST((` + dl.EpochSeconds("ts") + ` - ` + dl.EpochSeconds("?") + `) / ? AS INTEGER) AS bucket,
		COUNT(*) AS n
		FROM error_events
		WHERE org_id = ? AND project_id = ? AND ts >= ? AND ts < ?
		AND group_key IN (` + strings.Join(placeholders, ",") + `)
		GROUP BY group_key, bucket`
	// reorder args to match new query
	args = append([]any{since.UTC().Format(timeFmt), bucketSec, string(orgID), string(projectID),
		since.UTC().Format(timeFmt), until.UTC().Format(timeFmt)}, args[4:]...)
	rows, err := s.db.SQL().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			gk     string
			bucket int
			n      int64
		)
		if err := rows.Scan(&gk, &bucket, &n); err != nil {
			return nil, err
		}
		if bucket < 0 || bucket >= buckets {
			continue
		}
		out[gk][bucket] = uint32(n) //nolint:gosec // G115: a per-hour event count; saturating at 4e9 is not a concern for a sparkline
	}
	return out, rows.Err()
}

// LastEventBeforePerGroup returns, for each requested group_key, the most
// recent event timestamp strictly earlier than `cutoff` (typically `now-48h`).
// Missing keys mean "no events older than cutoff for this group" — the
// caller treats that as not-resurfaced. One bulk query (GROUP BY) is cheaper
// than N point queries for the typical 20–50 group listing page.
func (s *EventStore) LastEventBeforePerGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, cutoff time.Time) (map[string]time.Time, error) {
	out := make(map[string]time.Time, len(groupKeys))
	if len(groupKeys) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(groupKeys))
	args := []any{string(orgID), string(projectID), cutoff.UTC().Format(timeFmt)}
	for i, k := range groupKeys {
		placeholders[i] = "?"
		args = append(args, k)
	}
	q := `SELECT group_key, MAX(ts) FROM error_events
		WHERE org_id = ? AND project_id = ? AND ts < ?
		AND group_key IN (` + strings.Join(placeholders, ",") + `)
		GROUP BY group_key`
	rows, err := s.db.SQL().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var gk, tsStr string
		if err := rows.Scan(&gk, &tsStr); err != nil {
			return nil, err
		}
		if tsStr == "" {
			continue
		}
		t, err := parseTime(tsStr)
		if err != nil {
			return nil, err
		}
		out[gk] = t
	}
	return out, rows.Err()
}

// ListProjectReleases returns deploy markers in [since, now]: the distinct
// non-empty releases seen on error_events unioned with the deploys table, each
// with its first-seen timestamp (the earlier one when both sources have it),
// newest first, capped at limit after the union. A deploy reported without a
// release comes back as "deploy", once per call. Both queries filter on org_id
// and project_id.
func (s *EventStore) ListProjectReleases(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since time.Time, limit int) ([]domain.ProjectRelease, error) {
	if limit <= 0 {
		limit = 10
	}
	sinceStr := since.UTC().Format(timeFmt)

	// Deploys in the window, in two bounded queries so that neither a noisy
	// caller nor many deploys of one release can misdate a marker: named
	// deploys collapse to one row per release at their earliest time; unnamed
	// ones are each their own marker (newest 200).
	var deploys []domain.ProjectRelease
	scanDeploys := func(query string, unnamed bool) error {
		drows, err := s.db.SQL().QueryContext(ctx, query, string(orgID), string(projectID), sinceStr)
		if err != nil {
			return err
		}
		defer drows.Close()
		for drows.Next() {
			var rel, tsStr string
			if err := drows.Scan(&rel, &tsStr); err != nil {
				return err
			}
			t, err := parseTime(tsStr)
			if err != nil {
				return err
			}
			deploys = append(deploys, domain.ProjectRelease{Release: rel, FirstSeenAt: t, Unnamed: unnamed})
		}
		return drows.Err()
	}
	if err := scanDeploys(`
		SELECT release, MIN(deployed_at)
		FROM deploys
		WHERE org_id = ? AND project_id = ? AND deployed_at >= ? AND release <> ''
		GROUP BY release
		ORDER BY MIN(deployed_at) DESC
		LIMIT 200`, false); err != nil {
		return nil, err
	}
	if err := scanDeploys(`
		SELECT release, deployed_at
		FROM deploys
		WHERE org_id = ? AND project_id = ? AND deployed_at >= ? AND release = ''
		ORDER BY deployed_at DESC
		LIMIT 200`, true); err != nil {
		return nil, err
	}

	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT release, MIN(ts) AS first_seen
		FROM error_events
		WHERE org_id = ? AND project_id = ? AND ts >= ?
		  AND release IS NOT NULL AND release <> ''
		GROUP BY release
		ORDER BY first_seen DESC
		LIMIT ?`,
		string(orgID), string(projectID), sinceStr, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	merged := make([]domain.ProjectRelease, 0, limit+len(deploys))
	idx := make(map[string]int, limit+len(deploys))
	add := func(rel string, t time.Time) {
		if i, ok := idx[rel]; ok {
			if t.Before(merged[i].FirstSeenAt) {
				merged[i].FirstSeenAt = t
			}
			return
		}
		idx[rel] = len(merged)
		merged = append(merged, domain.ProjectRelease{Release: rel, FirstSeenAt: t})
	}
	for rows.Next() {
		var rel, tsStr string
		if err := rows.Scan(&rel, &tsStr); err != nil {
			return nil, err
		}
		t, err := parseTime(tsStr)
		if err != nil {
			return nil, err
		}
		add(rel, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// A named deploy whose release has older errors outside the top `limit`
	// above must carry its true (earlier) error time, or it would be listed at
	// the later deploy time and displace newer releases. Look those up.
	var named []any
	seen := map[string]bool{}
	for _, d := range deploys {
		if !d.Unnamed && !seen[d.Release] {
			seen[d.Release] = true
			named = append(named, d.Release)
		}
	}
	if len(named) > 0 {
		args := append([]any{string(orgID), string(projectID), sinceStr}, named...)
		lrows, err := s.db.SQL().QueryContext(ctx, `
			SELECT release, MIN(ts)
			FROM error_events
			WHERE org_id = ? AND project_id = ? AND ts >= ?
			  AND release IN (`+strings.TrimSuffix(strings.Repeat("?,", len(named)), ",")+`)
			GROUP BY release`, args...)
		if err != nil {
			return nil, err
		}
		defer lrows.Close()
		for lrows.Next() {
			var rel, tsStr string
			if err := lrows.Scan(&rel, &tsStr); err != nil {
				return nil, err
			}
			t, err := parseTime(tsStr)
			if err != nil {
				return nil, err
			}
			add(rel, t)
		}
		if err := lrows.Err(); err != nil {
			return nil, err
		}
	}

	// An unnamed deploy is its own "deploy" marker every time.
	for _, d := range deploys {
		if d.Unnamed {
			merged = append(merged, domain.ProjectRelease{Release: "deploy", FirstSeenAt: d.FirstSeenAt, Unnamed: true})
			continue
		}
		add(d.Release, d.FirstSeenAt)
	}
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].FirstSeenAt.After(merged[j].FirstSeenAt) })
	if len(merged) > limit {
		merged = merged[:limit]
	}
	return merged, nil
}

// CountErrorsInWindow counts one project's error events in [since, until).
// project_id alone is not a tenant boundary: ids are opaque strings a caller
// could get wrong, so the org predicate leads.
func (s *EventStore) CountErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error) {
	var n int64
	row := s.db.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM error_events
		WHERE org_id = ? AND project_id = ? AND ts >= ? AND ts < ?`,
		string(orgID), string(projectID),
		since.UTC().Format(timeFmt),
		until.UTC().Format(timeFmt),
	)
	if err := row.Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// CountErrorsInWindowByPlatform is CountErrorsInWindow narrowed to one
// platform; the spike alert uses it to say how many events came from browsers.
func (s *EventStore) CountErrorsInWindowByPlatform(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, platform string, since, until time.Time) (int64, error) {
	var n int64
	row := s.db.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM error_events
		WHERE org_id = ? AND project_id = ? AND platform = ? AND ts >= ? AND ts < ?`,
		string(orgID), string(projectID), platform,
		since.UTC().Format(timeFmt), until.UTC().Format(timeFmt))
	if err := row.Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *EventStore) ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	args := []any{string(q.OrgID)}
	sqlStr := `SELECT ` + errorGroupCols + ` FROM error_groups WHERE org_id = ?`
	if q.ProjectID != nil {
		sqlStr += ` AND project_id = ?`
		args = append(args, string(*q.ProjectID))
	}
	if q.Status != "" {
		sqlStr += ` AND status = ?`
		args = append(args, q.Status)
	}
	if q.Search != "" {
		sqlStr += ` AND title LIKE ?`
		args = append(args, "%"+q.Search+"%")
	}
	switch q.Source {
	case "browser":
		sqlStr += ` AND platform = 'javascript'`
	case "server":
		sqlStr += ` AND platform != 'javascript'`
	}
	if q.Since != nil {
		sqlStr += ` AND last_seen >= ?`
		args = append(args, q.Since.UTC().Format(timeFmt))
	}
	if q.Until != nil {
		sqlStr += ` AND last_seen < ?`
		args = append(args, q.Until.UTC().Format(timeFmt))
	}
	// Snooze filter — defaults are decided by the caller (handler); the storage
	// layer just translates "active" / "snoozed" into SQL.
	if q.SnoozeFilter == "active" || q.SnoozeFilter == "snoozed" {
		now := time.Now().UTC()
		if q.AsOf != nil {
			now = q.AsOf.UTC()
		}
		nowStr := now.Format(timeFmt)
		if q.SnoozeFilter == "active" {
			sqlStr += ` AND (snoozed_until IS NULL OR snoozed_until < ?)`
		} else {
			sqlStr += ` AND snoozed_until IS NOT NULL AND snoozed_until >= ?`
		}
		args = append(args, nowStr)
	}
	sqlStr += ` ORDER BY last_seen DESC LIMIT ? OFFSET ?`
	args = append(args, limit, q.Offset)

	rows, err := s.db.SQL().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ErrorGroup
	for rows.Next() {
		g, err := scanErrorGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *EventStore) ListErrorEvents(ctx context.Context, q domain.ErrorEventQuery) ([]domain.ErrorEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	args := []any{string(q.OrgID), string(q.ProjectID), q.GroupKey}
	sqlStr := `SELECT id, org_id, project_id, group_key, ts, level, platform, message,
		             exc_type, exc_value, stack_frames_json, tags_json, extra_json,
		             release, environment, server_name,
		             request_json, user_json, breadcrumbs_json
		FROM error_events
		WHERE org_id = ? AND project_id = ? AND group_key = ?`
	if q.Since != nil {
		sqlStr += ` AND ts >= ?`
		args = append(args, q.Since.UTC().Format(timeFmt))
	}
	if q.Until != nil {
		sqlStr += ` AND ts < ?`
		args = append(args, q.Until.UTC().Format(timeFmt))
	}
	sqlStr += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, q.Offset)

	rows, err := s.db.SQL().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ErrorEvent
	for rows.Next() {
		var e domain.ErrorEvent
		var tsStr string
		var stackJSON, tagsJSON, extraJSON, requestJSON, userJSON, breadcrumbsJSON []byte
		var platform, release, environment, serverName sql.NullString
		if err := rows.Scan(&e.ID, &e.OrgID, &e.ProjectID, &e.GroupKey, &tsStr,
			&e.Level, &platform, &e.Message, &e.ExcType, &e.ExcValue,
			&stackJSON, &tagsJSON, &extraJSON,
			&release, &environment, &serverName,
			&requestJSON, &userJSON, &breadcrumbsJSON); err != nil {
			return nil, err
		}
		t, err := parseTime(tsStr)
		if err != nil {
			return nil, err
		}
		e.Timestamp = t
		e.Platform = platform.String
		e.Release = release.String
		e.Environment = environment.String
		e.ServerName = serverName.String
		_ = json.Unmarshal(stackJSON, &e.StackTrace)
		_ = json.Unmarshal(tagsJSON, &e.Tags)
		_ = json.Unmarshal(extraJSON, &e.Extra)
		if len(requestJSON) > 0 {
			var rc domain.RequestContext
			if err := json.Unmarshal(requestJSON, &rc); err == nil {
				e.Request = &rc
			}
		}
		if len(userJSON) > 0 {
			var uc domain.UserContext
			if err := json.Unmarshal(userJSON, &uc); err == nil {
				e.User = &uc
			}
		}
		if len(breadcrumbsJSON) > 0 {
			_ = json.Unmarshal(breadcrumbsJSON, &e.Breadcrumbs)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpdateGroupStatus updates the status field of a single error group.
// status must be one of "open", "resolved", "muted". Unknown values are
// accepted by the storage layer; the handler validates before calling.
func (s *EventStore) UpdateGroupStatus(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, status string) error {
	res, err := s.db.SQL().ExecContext(ctx,
		`UPDATE error_groups SET status = ?
		 WHERE org_id = ? AND project_id = ? AND group_key = ?`,
		status, string(orgID), string(projectID), groupKey,
	)
	if err != nil {
		return fmt.Errorf("UpdateGroupStatus: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// SetGroupAssignee sets or clears the owner. Returns ErrNotFound if the group
// doesn't exist; callers should treat that as a 404.
func (s *EventStore) SetGroupAssignee(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, assignee *domain.UserID) error {
	var val any
	if assignee != nil && *assignee != "" {
		val = string(*assignee)
	}
	res, err := s.db.SQL().ExecContext(ctx,
		`UPDATE error_groups SET assignee_user = ?
		 WHERE org_id = ? AND project_id = ? AND group_key = ?`,
		val, string(orgID), string(projectID), groupKey)
	if err != nil {
		return fmt.Errorf("SetGroupAssignee: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// SetGroupSnooze writes snoozed_until. Passing nil clears the field.
func (s *EventStore) SetGroupSnooze(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, until *time.Time) error {
	var val any
	if until != nil {
		val = until.UTC().Format(timeFmt)
	}
	res, err := s.db.SQL().ExecContext(ctx,
		`UPDATE error_groups SET snoozed_until = ?
		 WHERE org_id = ? AND project_id = ? AND group_key = ?`,
		val, string(orgID), string(projectID), groupKey)
	if err != nil {
		return fmt.Errorf("SetGroupSnooze: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// SetGroupIssueURL sets or clears (empty == clear) the per-group ticket URL.
// Validation is the handler's job; storage stores whatever string it gets.
func (s *EventStore) SetGroupIssueURL(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, url string) error {
	var val any
	if url != "" {
		val = url
	}
	res, err := s.db.SQL().ExecContext(ctx,
		`UPDATE error_groups SET issue_url = ?
		 WHERE org_id = ? AND project_id = ? AND group_key = ?`,
		val, string(orgID), string(projectID), groupKey)
	if err != nil {
		return fmt.Errorf("SetGroupIssueURL: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// SetGroupAlertRule writes the three rule columns atomically. Pass threshold
// == nil to clear all three (the rule is all-or-nothing).
func (s *EventStore) SetGroupAlertRule(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, threshold, windowMinutes *int, routingKeyID *domain.RoutingKeyID) error {
	var (
		thrVal, winVal, rkVal any
	)
	if threshold != nil {
		thrVal = *threshold
	}
	if windowMinutes != nil {
		winVal = *windowMinutes
	}
	if routingKeyID != nil && *routingKeyID != "" {
		rkVal = string(*routingKeyID)
	}
	res, err := s.db.SQL().ExecContext(ctx,
		`UPDATE error_groups
		   SET alert_threshold = ?, alert_window_minutes = ?, alert_routing_key_id = ?
		 WHERE org_id = ? AND project_id = ? AND group_key = ?`,
		thrVal, winVal, rkVal, string(orgID), string(projectID), groupKey)
	if err != nil {
		return fmt.Errorf("SetGroupAlertRule: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ListGroupsWithThreshold returns groups that have an active per-group rule
// (alert_threshold IS NOT NULL) for one org. The evaluator iterates this on
// each tick; the partial index makes the scan cheap.
//
// Filters applied here (instead of in the trigger code) so anyone calling this
// gets a sensible "currently arm-able" list:
//   - status must be 'open' (resolved/muted groups never fire)
//   - snoozed_until is either null or in the past
func (s *EventStore) ListGroupsWithThreshold(ctx context.Context, orgID domain.OrgID, asOf time.Time) ([]domain.ErrorGroup, error) {
	nowStr := asOf.UTC().Format(timeFmt)
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT `+errorGroupCols+` FROM error_groups
		WHERE org_id = ?
		  AND alert_threshold IS NOT NULL
		  AND alert_window_minutes IS NOT NULL
		  AND status = 'open'
		  AND (snoozed_until IS NULL OR snoozed_until < ?)`,
		string(orgID), nowStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ErrorGroup
	for rows.Next() {
		g, err := scanErrorGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// CountGroupEventsSince counts events for a single group with ts >= since.
func (s *EventStore) CountGroupEventsSince(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, since time.Time) (int64, error) {
	var n int64
	row := s.db.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM error_events
		WHERE org_id = ? AND project_id = ? AND group_key = ? AND ts >= ?`,
		string(orgID), string(projectID), groupKey, since.UTC().Format(timeFmt))
	if err := row.Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// RecordErrorTimeline appends one audit row to error_group_timeline. Mirrors
// MetaStore.RecordTimeline (alerts) line-for-line so the two pages can share
// a template switch on `kind`.
func (s *EventStore) RecordErrorTimeline(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, kind string, actor, target *domain.UserID, body string, at time.Time) error {
	id, err := newErrorTimelineID()
	if err != nil {
		return err
	}
	var actorVal, targetVal any
	if actor != nil && *actor != "" {
		actorVal = string(*actor)
	}
	if target != nil && *target != "" {
		targetVal = string(*target)
	}
	_, err = s.db.SQL().ExecContext(ctx,
		`INSERT INTO error_group_timeline (id, org_id, project_id, group_key, kind, actor_user_id, target_user_id, body, created_at)
		   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, string(orgID), string(projectID), groupKey, kind, actorVal, targetVal, body,
		at.UTC().Format(timeFmt))
	return err
}

// ListErrorTimeline returns entries newest-first, capped at limit (default 100).
func (s *EventStore) ListErrorTimeline(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, limit int) ([]domain.ErrorGroupTimelineEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT id, org_id, project_id, group_key, kind, actor_user_id, target_user_id, body, created_at
		FROM error_group_timeline
		WHERE org_id = ? AND project_id = ? AND group_key = ?
		ORDER BY created_at DESC, id DESC
		LIMIT ?`,
		string(orgID), string(projectID), groupKey, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ErrorGroupTimelineEntry
	for rows.Next() {
		var (
			e             domain.ErrorGroupTimelineEntry
			actor, target sql.NullString
			createdAt     string
		)
		if err := rows.Scan(&e.ID, &e.OrgID, &e.ProjectID, &e.GroupKey, &e.Kind,
			&actor, &target, &e.Body, &createdAt); err != nil {
			return nil, err
		}
		if actor.Valid && actor.String != "" {
			u := domain.UserID(actor.String)
			e.ActorID = &u
		}
		if target.Valid && target.String != "" {
			u := domain.UserID(target.String)
			e.TargetID = &u
		}
		e.CreatedAt, _ = parseTime(createdAt)
		out = append(out, e)
	}
	return out, rows.Err()
}

func newErrorTimelineID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "etl_" + hex.EncodeToString(b), nil
}

// Compile-time check that *EventStore satisfies the full EventStore interface.
var _ domain.EventStore = (*EventStore)(nil)
