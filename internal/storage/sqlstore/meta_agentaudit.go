// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// agentAuditPruneChunk bounds one agent_audit DELETE. Smaller than
// pruneChunkSize because every row carries a gzip blob: on SQLite's single
// connection a 5000-row delete of blobs is the prune stall again.
const agentAuditPruneChunk = 500

// OrgPrivacySecret returns the org's Lens secret, creating 32 random bytes on
// first use. Two racing first calls both insert with ON CONFLICT DO NOTHING
// and both read back the one row that won.
func (s *MetaStore) OrgPrivacySecret(ctx context.Context, orgID domain.OrgID) ([]byte, error) {
	var secret []byte
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT secret FROM org_privacy_secrets WHERE org_id = ?`, string(orgID)).Scan(&secret)
	if err == nil {
		return secret, nil
	}
	if !errors.Is(mapErr(err), domain.ErrNotFound) {
		return nil, fmt.Errorf("OrgPrivacySecret: %w", err)
	}
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("OrgPrivacySecret: %w", err)
	}
	if _, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO org_privacy_secrets(org_id, secret, created_at) VALUES (?, ?, ?)
		 ON CONFLICT(org_id) DO NOTHING`,
		string(orgID), fresh, time.Now().UTC().Format(timeFmt)); err != nil {
		return nil, fmt.Errorf("OrgPrivacySecret insert: %w", err)
	}
	if err := s.db.SQL().QueryRowContext(ctx,
		`SELECT secret FROM org_privacy_secrets WHERE org_id = ?`, string(orgID)).Scan(&secret); err != nil {
		return nil, fmt.Errorf("OrgPrivacySecret read back: %w", err)
	}
	return secret, nil
}

// InsertAgentAudit appends one row. Only the audit writer in internal/auth
// calls it.
func (s *MetaStore) InsertAgentAudit(ctx context.Context, r *domain.AgentAuditRow) error {
	truncated := 0
	if r.OutputTruncated {
		truncated = 1
	}
	_, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO agent_audit(id, org_id, key_id, owner_user_id, ts, duration_ms, client, tool,
		     method, route, project_id, input_json, output_gz, output_bytes, output_truncated,
		     output_sha256, row_count, status, prev_hash, row_hash, privacy)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, string(r.OrgID), string(r.KeyID), string(r.OwnerUserID), r.Timestamp.UTC().Format(timeFmt),
		r.DurationMS, r.Client, r.Tool, r.Method, r.Route, string(r.ProjectID), r.InputJSON,
		r.OutputGz, r.OutputBytes, truncated, r.OutputSHA256, r.RowCount, r.Status, r.PrevHash, r.RowHash, r.Privacy)
	if err != nil {
		return fmt.Errorf("InsertAgentAudit: %w", err)
	}
	return nil
}

// ListAgentAudit returns a key's rows, newest first, capped at limit (default
// and ceiling 200).
func (s *MetaStore) ListAgentAudit(ctx context.Context, orgID domain.OrgID, keyID domain.AgentKeyID, limit int) ([]domain.AgentAuditRow, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, key_id, owner_user_id, ts, duration_ms, client, tool, method, route,
		        project_id, input_json, output_gz, output_bytes, output_truncated, output_sha256,
		        row_count, status, prev_hash, row_hash
		   FROM agent_audit WHERE org_id = ? AND key_id = ? ORDER BY ts DESC, id DESC LIMIT ?`,
		string(orgID), string(keyID), limit)
	if err != nil {
		return nil, fmt.Errorf("ListAgentAudit: %w", err)
	}
	defer rows.Close()
	var out []domain.AgentAuditRow
	for rows.Next() {
		var r domain.AgentAuditRow
		var tsStr string
		var truncated int
		if err := rows.Scan(&r.ID, &r.OrgID, &r.KeyID, &r.OwnerUserID, &tsStr, &r.DurationMS, &r.Client,
			&r.Tool, &r.Method, &r.Route, &r.ProjectID, &r.InputJSON, &r.OutputGz, &r.OutputBytes,
			&truncated, &r.OutputSHA256, &r.RowCount, &r.Status, &r.PrevHash, &r.RowHash); err != nil {
			return nil, err
		}
		if r.Timestamp, err = parseTime(tsStr); err != nil {
			return nil, err
		}
		r.OutputTruncated = truncated != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneAgentAudit deletes one org's audit rows older than before, in batches
// of agentAuditPruneChunk so the connection is handed back between batches.
// agent_audit is not partitioned on either engine, so the dialect's
// physical-row-id delete is correct on both. A cancelled context stops the
// pass without an error.
func (s *MetaStore) PruneAgentAudit(ctx context.Context, orgID domain.OrgID, before time.Time) (int64, error) {
	stmt := s.db.Dialect().ChunkedDelete("agent_audit", "org_id = ? AND ts < ?", agentAuditPruneChunk)
	cutoff := before.UTC().Format(timeFmt)
	var total int64
	for ctx.Err() == nil {
		res, err := s.db.SQL().ExecContext(ctx, stmt, string(orgID), cutoff)
		if err != nil {
			return total, fmt.Errorf("prune agent_audit: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
		if n < agentAuditPruneChunk {
			break
		}
	}
	return total, nil
}

// agentAuditMetaColumns are an audit row's columns without its output blob
// and hash chain: what a listing shows.
const agentAuditMetaColumns = `id, org_id, key_id, owner_user_id, ts, duration_ms, client, tool, method, route,
	project_id, input_json, output_bytes, output_truncated, output_sha256, row_count, status, privacy`

// ListAgentAuditCalls returns the rows q selects, newest first, without their
// output blob. A non-nil, empty q.ProjectIDs selects nothing. The status
// classes mirror domain.AgentCallStatus.
func (s *MetaStore) ListAgentAuditCalls(ctx context.Context, q domain.AgentAuditQuery) ([]domain.AgentAuditRow, error) {
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	where := []string{"org_id = ?"}
	args := []any{string(q.OrgID)}
	if q.KeyID != "" {
		where = append(where, "key_id = ?")
		args = append(args, string(q.KeyID))
	}
	if q.ProjectIDs != nil {
		if len(q.ProjectIDs) == 0 {
			return nil, nil
		}
		marks := make([]string, len(q.ProjectIDs))
		for i, p := range q.ProjectIDs {
			marks[i] = "?"
			args = append(args, string(p))
		}
		where = append(where, "project_id IN ("+strings.Join(marks, ", ")+")")
	}
	if q.Tool != "" {
		where = append(where, "(tool = ? OR route = ?)")
		args = append(args, q.Tool, q.Tool)
	}
	switch q.Status {
	case "":
	case domain.AgentCallOK:
		where = append(where, "status < 400")
	case domain.AgentCallDenied:
		where = append(where, "status IN (401, 403, 404, 429)")
	case domain.AgentCallError:
		where = append(where, "status >= 400 AND status NOT IN (401, 403, 404, 429)")
	default:
		return nil, fmt.Errorf("ListAgentAuditCalls: unknown status filter %q", q.Status)
	}
	if !q.Since.IsZero() {
		where = append(where, "ts >= ?")
		args = append(args, q.Since.UTC().Format(timeFmt))
	}
	if !q.Before.TS.IsZero() {
		ts := q.Before.TS.UTC().Format(timeFmt)
		where = append(where, "(ts < ? OR (ts = ? AND id < ?))")
		args = append(args, ts, ts, q.Before.ID)
	}
	args = append(args, limit)
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT `+agentAuditMetaColumns+` FROM agent_audit WHERE `+strings.Join(where, " AND ")+
			` ORDER BY ts DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("ListAgentAuditCalls: %w", err)
	}
	defer rows.Close()
	var out []domain.AgentAuditRow
	for rows.Next() {
		r, err := scanAgentAuditMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetAgentAuditCall returns one row of the org with its output blob.
func (s *MetaStore) GetAgentAuditCall(ctx context.Context, orgID domain.OrgID, id string) (*domain.AgentAuditRow, error) {
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT `+agentAuditMetaColumns+`, output_gz FROM agent_audit WHERE org_id = ? AND id = ?`,
		string(orgID), id)
	var gz []byte
	r, err := scanAgentAuditMeta(row, &gz)
	if err != nil {
		return nil, err
	}
	r.OutputGz = gz
	return r, nil
}

// scanAgentAuditMeta scans agentAuditMetaColumns followed by extra
// destinations.
func scanAgentAuditMeta(row scanRow, extra ...any) (*domain.AgentAuditRow, error) {
	var (
		r         domain.AgentAuditRow
		tsStr     string
		truncated int
	)
	dest := append([]any{&r.ID, &r.OrgID, &r.KeyID, &r.OwnerUserID, &tsStr, &r.DurationMS, &r.Client, &r.Tool,
		&r.Method, &r.Route, &r.ProjectID, &r.InputJSON, &r.OutputBytes, &truncated, &r.OutputSHA256,
		&r.RowCount, &r.Status, &r.Privacy}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, mapErr(err)
	}
	ts, err := parseTime(tsStr)
	if err != nil {
		return nil, err
	}
	r.Timestamp = ts
	r.OutputTruncated = truncated != 0
	return &r, nil
}
