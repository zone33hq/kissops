// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// hostLineageCap bounds how far HostLineage walks back. Fifty redeploys is
// far more than 14 days of metrics retention can chart.
const hostLineageCap = 50

// SupersedeSilentHosts applies the redeploy rule: host O is replaced by host N when, in the same
// org and project, they share a non-empty hostname, O is a head that has been
// silent for domain.HostSupersedeAfter, and N is a live head that first
// reported after O did. Several candidates: the newest first_seen wins.
//
// It is run from the host-offline trigger tick, before offline hosts are
// listed, so a redeploy never pages whichever side comes up first.
func (s *MetaStore) SupersedeSilentHosts(ctx context.Context, orgID domain.OrgID, now time.Time) (int, error) {
	cutoff := now.Add(-domain.HostSupersedeAfter).UTC().Format(timeFmt)
	rows, err := s.db.SQL().QueryContext(ctx, `
		SELECT o.project_id, o.agent_id, n.agent_id, n.first_seen
		FROM hosts o
		JOIN hosts n
		  ON n.org_id = o.org_id AND n.project_id = o.project_id
		 AND n.hostname = o.hostname AND n.agent_id <> o.agent_id
		WHERE o.org_id = ? AND o.hostname <> '' AND o.replaced_by IS NULL
		  AND o.last_seen < ?
		  AND n.replaced_by IS NULL AND n.last_seen >= ? AND n.first_seen > o.first_seen
		ORDER BY o.project_id, o.agent_id, n.first_seen DESC`,
		string(orgID), cutoff, cutoff)
	if err != nil {
		return 0, fmt.Errorf("SupersedeSilentHosts: %w", err)
	}
	type pair struct {
		projectID, oldID, newID, newFirstSeen string
	}
	var pairs []pair
	seen := map[string]bool{}
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.projectID, &p.oldID, &p.newID, &p.newFirstSeen); err != nil {
			rows.Close()
			return 0, err
		}
		// Rows arrive newest successor first per old host; keep only that one.
		key := p.projectID + "\x00" + p.oldID
		if seen[key] {
			continue
		}
		seen[key] = true
		pairs = append(pairs, p)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	replaced := 0
	for _, p := range pairs {
		n, err := s.supersedeOne(ctx, orgID, p.projectID, p.oldID, p.newID, p.newFirstSeen, cutoff)
		if err != nil {
			return replaced, err
		}
		replaced += n
	}
	return replaced, nil
}

// supersedeOne marks one host replaced and copies its project links to the
// successor, in one transaction. The update re-checks silence and head-ness,
// so a host that reported again since the candidate read is left alone.
func (s *MetaStore) supersedeOne(ctx context.Context, orgID domain.OrgID, projectID, oldID, newID, newFirstSeen, cutoff string) (int, error) {
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		UPDATE hosts SET replaced_by = ?, replaced_at = ?
		WHERE org_id = ? AND project_id = ? AND agent_id = ?
		  AND replaced_by IS NULL AND last_seen < ?`,
		newID, newFirstSeen, string(orgID), projectID, oldID, cutoff)
	if err != nil {
		return 0, fmt.Errorf("supersede host: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, nil
	}
	// Old links stay in place: the old host is hidden, so they are harmless.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO host_project_links (org_id, agent_id, project_id, linked_at)
		SELECT org_id, ?, project_id, linked_at FROM host_project_links
		WHERE org_id = ? AND agent_id = ?
		ON CONFLICT(org_id, agent_id, project_id) DO NOTHING`,
		newID, string(orgID), oldID); err != nil {
		return 0, fmt.Errorf("copy host links: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return 1, nil
}

// ListOfflineHosts returns the org's head hosts whose last report is older
// than cutoff, across every project.
func (s *MetaStore) ListOfflineHosts(ctx context.Context, orgID domain.OrgID, cutoff time.Time) ([]domain.Host, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT org_id, project_id, agent_id, hostname, first_seen, last_seen,
               distro_id, distro_version, kernel_version, cpu_model, cpu_cores,
               total_mem_bytes, agent_version,
               security_updates_pending, other_updates_pending, updates_checked_at,
               replaced_by, replaced_at
        FROM hosts WHERE org_id = ? AND replaced_by IS NULL AND last_seen < ?
        ORDER BY project_id, last_seen`,
		string(orgID), cutoff.UTC().Format(timeFmt))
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

// HostLineage walks replaced_by backwards from agentID: the host itself plus
// every host it replaced, directly or through a chain of redeploys. Several
// silent hosts can name the same successor, so the walk is breadth-first
// rather than a single chain. Oldest first; when the cap is hit the newest
// instances are the ones kept. Empty when agentID is not a host.
func (s *MetaStore) HostLineage(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentID string) ([]domain.HostInstance, error) {
	var out []domain.HostInstance
	row := s.db.SQL().QueryRowContext(ctx, `
		SELECT agent_id, first_seen, last_seen, replaced_at FROM hosts
		WHERE org_id = ? AND project_id = ? AND agent_id = ?`,
		string(orgID), string(projectID), agentID)
	head, err := scanHostInstance(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	out = append(out, head)
	visited := map[string]bool{agentID: true}
	queue := []string{agentID}
	for len(queue) > 0 && len(out) < hostLineageCap {
		succ := queue[0]
		queue = queue[1:]
		rows, err := s.db.SQL().QueryContext(ctx, `
			SELECT agent_id, first_seen, last_seen, replaced_at FROM hosts
			WHERE org_id = ? AND project_id = ? AND replaced_by = ?
			ORDER BY first_seen DESC`,
			string(orgID), string(projectID), succ)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			inst, err := scanHostInstance(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			if visited[inst.AgentID] || len(out) >= hostLineageCap {
				continue
			}
			visited[inst.AgentID] = true
			out = append(out, inst)
			queue = append(queue, inst.AgentID)
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out, nil
}

func scanHostInstance(r rowScanner) (domain.HostInstance, error) {
	var (
		inst              domain.HostInstance
		firstStr, lastStr string
		replacedAt        sql.NullString
	)
	if err := r.Scan(&inst.AgentID, &firstStr, &lastStr, &replacedAt); err != nil {
		return inst, err
	}
	inst.FirstSeen, _ = parseTime(firstStr)
	inst.LastSeen, _ = parseTime(lastStr)
	if replacedAt.Valid {
		inst.ReplacedAt, _ = parseTime(replacedAt.String)
	}
	return inst, nil
}

// ForgetHost deletes a host together with its lineage predecessors and every
// project link they hold. Metric rows are left to retention: a bulk delete on
// SQLite's single connection is what stalls the server during prunes.
func (s *MetaStore) ForgetHost(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentID string) error {
	lineage, err := s.HostLineage(ctx, orgID, projectID, agentID)
	if err != nil {
		return err
	}
	if len(lineage) == 0 {
		return domain.ErrNotFound
	}
	placeholders := make([]string, len(lineage))
	ids := make([]any, len(lineage))
	for i, inst := range lineage {
		placeholders[i] = "?"
		ids[i] = inst.AgentID
	}
	in := strings.Join(placeholders, ",")
	args := append([]any{string(orgID)}, ids...)

	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM host_project_links WHERE org_id = ? AND agent_id IN (`+in+`)`,
		args...); err != nil {
		return fmt.Errorf("ForgetHost links: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM hosts WHERE org_id = ? AND agent_id IN (`+in+`) AND project_id = ?`,
		append(args, string(projectID))...); err != nil {
		return fmt.Errorf("ForgetHost: %w", err)
	}
	return tx.Commit()
}
