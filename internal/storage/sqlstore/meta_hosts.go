// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// UpsertHostSeen creates the host row on first sight (returning created=true)
// or bumps last_seen + hostname on subsequent batches. A host that was
// marked replaced and reports again is a head again: two live hosts with one
// hostname are a real collision and both show.
func (s *MetaStore) UpsertHostSeen(
	ctx context.Context,
	orgID domain.OrgID, projectID domain.ProjectID,
	agentID, hostname string, at time.Time,
) (bool, error) {
	if agentID == "" {
		return false, fmt.Errorf("UpsertHostSeen: empty agent_id")
	}
	atStr := at.UTC().Format(timeFmt)
	res, err := s.db.SQL().ExecContext(ctx, `
        INSERT INTO hosts (org_id, project_id, agent_id, hostname, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(org_id, project_id, agent_id) DO UPDATE SET
            hostname    = CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE hosts.hostname END,
            last_seen   = excluded.last_seen,
            replaced_by = NULL,
            replaced_at = NULL
        `,
		string(orgID), string(projectID), agentID, hostname, atStr, atStr,
	)
	if err != nil {
		return false, fmt.Errorf("UpsertHostSeen: %w", err)
	}
	n, _ := res.RowsAffected()
	// SQLite returns 1 for INSERT and (on most builds) 2 for the conflict path.
	return n == 1, nil
}

// UpsertHostInventory applies an inventory snapshot to the hosts row, creating
// it if missing (e.g. when inventory POST arrives before the first metrics POST).
func (s *MetaStore) UpsertHostInventory(ctx context.Context, inv *domain.HostInventory) error {
	if inv.AgentID == "" {
		return fmt.Errorf("UpsertHostInventory: empty agent_id")
	}
	tsStr := inv.Timestamp.UTC().Format(timeFmt)
	var updatedStr any
	if !inv.UpdatesCheckedAt.IsZero() {
		updatedStr = inv.UpdatesCheckedAt.UTC().Format(timeFmt)
	}
	_, err := s.db.SQL().ExecContext(ctx, `
        INSERT INTO hosts (
            org_id, project_id, agent_id, hostname, first_seen, last_seen,
            distro_id, distro_version, kernel_version, cpu_model, cpu_cores,
            total_mem_bytes, agent_version,
            security_updates_pending, other_updates_pending, updates_checked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(org_id, project_id, agent_id) DO UPDATE SET
            hostname                 = CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE hosts.hostname END,
            last_seen                = excluded.last_seen,
            distro_id                = excluded.distro_id,
            distro_version           = excluded.distro_version,
            kernel_version           = excluded.kernel_version,
            cpu_model                = excluded.cpu_model,
            cpu_cores                = excluded.cpu_cores,
            total_mem_bytes          = excluded.total_mem_bytes,
            agent_version            = excluded.agent_version,
            security_updates_pending = excluded.security_updates_pending,
            other_updates_pending    = excluded.other_updates_pending,
            updates_checked_at       = excluded.updates_checked_at,
            replaced_by              = NULL,
            replaced_at              = NULL
        `,
		string(inv.OrgID), string(inv.ProjectID), inv.AgentID, inv.Hostname,
		tsStr, tsStr,
		nullableStr(inv.DistroID), nullableStr(inv.DistroVersion), nullableStr(inv.KernelVersion),
		nullableStr(inv.CPUModel), nullableInt(inv.CPUCores),
		nullableUint64(inv.TotalMemBytes), nullableStr(inv.AgentVersion),
		inv.SecurityUpdatesPending, inv.OtherUpdatesPending, updatedStr,
	)
	if err != nil {
		return fmt.Errorf("UpsertHostInventory: %w", err)
	}
	return nil
}

// GetHost returns the latest-state row for one agent install.
func (s *MetaStore) GetHost(
	ctx context.Context,
	orgID domain.OrgID, projectID domain.ProjectID, agentID string,
) (*domain.Host, error) {
	row := s.db.SQL().QueryRowContext(ctx, `
        SELECT org_id, project_id, agent_id, hostname, first_seen, last_seen,
               distro_id, distro_version, kernel_version, cpu_model, cpu_cores,
               total_mem_bytes, agent_version,
               security_updates_pending, other_updates_pending, updates_checked_at,
               replaced_by, replaced_at
        FROM hosts WHERE org_id = ? AND project_id = ? AND agent_id = ?`,
		string(orgID), string(projectID), agentID)
	h, err := scanHostRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	return h, err
}

// ListHosts returns every head host belonging to (org, project),
// most-recently-seen first. Hosts replaced by a redeploy are left out.
func (s *MetaStore) ListHosts(
	ctx context.Context,
	orgID domain.OrgID, projectID domain.ProjectID,
) ([]domain.Host, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT org_id, project_id, agent_id, hostname, first_seen, last_seen,
               distro_id, distro_version, kernel_version, cpu_model, cpu_cores,
               total_mem_bytes, agent_version,
               security_updates_pending, other_updates_pending, updates_checked_at,
               replaced_by, replaced_at
        FROM hosts WHERE org_id = ? AND project_id = ? AND replaced_by IS NULL
        ORDER BY last_seen DESC`,
		string(orgID), string(projectID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Host
	for rows.Next() {
		h, err := scanHostRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanHostRow(r rowScanner) (*domain.Host, error) {
	var (
		h                                     domain.Host
		firstStr, lastStr                     string
		distroID, distroVer, kernel, cpuModel sql.NullString
		agentVer                              sql.NullString
		cpuCores                              sql.NullInt64
		totalMem                              sql.NullInt64
		updatesCheckedStr                     sql.NullString
		replacedBy, replacedAt                sql.NullString
		security, other                       int
	)
	if err := r.Scan(
		&h.OrgID, &h.ProjectID, &h.AgentID, &h.Hostname, &firstStr, &lastStr,
		&distroID, &distroVer, &kernel, &cpuModel, &cpuCores,
		&totalMem, &agentVer,
		&security, &other, &updatesCheckedStr,
		&replacedBy, &replacedAt,
	); err != nil {
		return nil, err
	}
	h.FirstSeen, _ = parseTime(firstStr)
	h.LastSeen, _ = parseTime(lastStr)
	if distroID.Valid {
		h.DistroID = distroID.String
	}
	if distroVer.Valid {
		h.DistroVersion = distroVer.String
	}
	if kernel.Valid {
		h.KernelVersion = kernel.String
	}
	if cpuModel.Valid {
		h.CPUModel = cpuModel.String
	}
	if cpuCores.Valid {
		h.CPUCores = int(cpuCores.Int64)
	}
	if totalMem.Valid {
		h.TotalMemBytes = uint64(totalMem.Int64) //nolint:gosec // G115: written by nullableUint64 below, never negative
	}
	if agentVer.Valid {
		h.AgentVersion = agentVer.String
	}
	h.SecurityUpdatesPending = security
	h.OtherUpdatesPending = other
	if t, err := nullTimeToPtr(updatesCheckedStr); err == nil && t != nil {
		h.UpdatesCheckedAt = t
	}
	if replacedBy.Valid {
		h.ReplacedBy = replacedBy.String
	}
	if replacedAt.Valid {
		h.ReplacedAt, _ = parseTime(replacedAt.String)
	}
	return &h, nil
}

// LinkHostToProject grants an additional project read-access to a host's
// telemetry. Idempotent. The host's owning project_id (in hosts) remains
// authoritative for alert evaluation.
func (s *MetaStore) LinkHostToProject(ctx context.Context, orgID domain.OrgID, agentID string, projectID domain.ProjectID) error {
	_, err := s.db.SQL().ExecContext(ctx, `
		INSERT INTO host_project_links (org_id, agent_id, project_id, linked_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(org_id, agent_id, project_id) DO NOTHING`,
		string(orgID), agentID, string(projectID), time.Now().UTC().Format(timeFmt))
	return err
}

// UnlinkHostFromProject removes the additional-visibility link.
func (s *MetaStore) UnlinkHostFromProject(ctx context.Context, orgID domain.OrgID, agentID string, projectID domain.ProjectID) error {
	_, err := s.db.SQL().ExecContext(ctx, `
		DELETE FROM host_project_links WHERE org_id = ? AND agent_id = ? AND project_id = ?`,
		string(orgID), agentID, string(projectID))
	return err
}

// ListLinkedHostsForProject returns head hosts that are linked into the given
// project but not owned by it. Used to widen the Hosts page beyond hosts.project_id.
func (s *MetaStore) ListLinkedHostsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.Host, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT h.org_id, h.project_id, h.agent_id, h.hostname, h.first_seen, h.last_seen,
		       h.distro_id, h.distro_version, h.kernel_version, h.cpu_model, h.cpu_cores,
		       h.total_mem_bytes, h.agent_version,
		       h.security_updates_pending, h.other_updates_pending, h.updates_checked_at,
		       h.replaced_by, h.replaced_at
		FROM host_project_links l
		JOIN hosts h ON h.org_id = l.org_id AND h.agent_id = l.agent_id
		WHERE l.org_id = ? AND l.project_id = ? AND h.project_id != l.project_id
		  AND h.replaced_by IS NULL
		ORDER BY h.last_seen DESC`,
		string(orgID), string(projectID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Host
	for rows.Next() {
		h, err := scanHostRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

// ListProjectLinksForHost returns the project_ids linked to a host (not
// including the host's own project_id).
func (s *MetaStore) ListProjectLinksForHost(ctx context.Context, orgID domain.OrgID, agentID string) ([]domain.ProjectID, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT project_id FROM host_project_links WHERE org_id = ? AND agent_id = ? ORDER BY linked_at`,
		string(orgID), agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProjectID
	for rows.Next() {
		var pid string
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		out = append(out, domain.ProjectID(pid))
	}
	return out, rows.Err()
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func nullableInt(i int) any {
	if i == 0 {
		return nil
	}
	return i
}
func nullableUint64(u uint64) any {
	if u == 0 {
		return nil
	}
	return int64(u) //nolint:gosec // G115: memory bytes; exceeding 2^63 is not a real host
}

// jsonOrNull marshals v as JSON or returns SQL NULL when v is nil/empty slice.
func jsonOrNull(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	// Detect "empty slice" via reflection-free path: marshal and compare.
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	s := string(b)
	if s == "null" || s == "[]" {
		return nil, nil
	}
	return b, nil
}

// ListProjectHosts answers "which hosts does this project see": the ones it
// owns plus the ones linked into it from another project.
//
// It exists because three callers were each merging those two lists by hand —
// the hosts page, the warroom vitals card, and the weekly digest — and the
// digest's copy was missing. A project whose only host was LINKED rather than
// owned therefore read "No hosts reporting." in its digest while the hosts page
// and the warroom showed that same host live, which is exactly what a prospect
// reported. One definition, so the three cannot disagree again.
//
// LinkedIDs is returned alongside because callers genuinely need it: the page
// badges those rows "linked", and their vitals live under the OWNING project,
// so they have to be fetched by agent id rather than by project.
func (s *MetaStore) ListProjectHosts(
	ctx context.Context,
	orgID domain.OrgID, projectID domain.ProjectID,
) (domain.ProjectHostView, error) {
	var v domain.ProjectHostView

	owned, err := s.ListHosts(ctx, orgID, projectID)
	if err != nil {
		return v, err
	}
	linked, err := s.ListLinkedHostsForProject(ctx, orgID, projectID)
	if err != nil {
		return v, err
	}

	v.Hosts = make([]domain.Host, 0, len(owned)+len(linked))
	v.Hosts = append(v.Hosts, owned...)
	v.LinkedIDs = make(map[string]bool, len(linked))
	seen := make(map[string]bool, len(owned)+len(linked))
	for _, h := range owned {
		seen[h.AgentID] = true
	}
	for _, h := range linked {
		if seen[h.AgentID] {
			// Owned and linked at once: ownership wins, no duplicate row.
			continue
		}
		seen[h.AgentID] = true
		v.LinkedIDs[h.AgentID] = true
		v.Hosts = append(v.Hosts, h)
	}
	return v, nil
}
