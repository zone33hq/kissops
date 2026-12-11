// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/zone33hq/kissops/internal/domain"
)

// IngestHardware writes one hardware-check snapshot for a host.
func (s *EventStore) IngestHardware(ctx context.Context, h *domain.HardwareCheck) error {
	mdJSON, err := jsonOrNull(h.MDRaids)
	if err != nil {
		return fmt.Errorf("encode mdraids: %w", err)
	}
	zpJSON, err := jsonOrNull(h.ZPools)
	if err != nil {
		return fmt.Errorf("encode zpools: %w", err)
	}
	degraded := 0
	if h.Degraded() {
		degraded = 1
	}
	_, err = s.db.SQL().ExecContext(ctx, `
        INSERT INTO hardware_checks (
            org_id, project_id, agent_id, ts,
            mdraids_json, zpools_json, has_degradation
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		string(h.OrgID), string(h.ProjectID), h.AgentID,
		h.Timestamp.UTC().Format(timeFmt),
		mdJSON, zpJSON, degraded,
	)
	if err != nil {
		return fmt.Errorf("IngestHardware: %w", err)
	}
	return nil
}

// LatestHardwarePerHost returns the most recent hardware_checks row per
// agent_id within (org, project). Map is keyed by agent_id. Used by the hosts
// page to render the RAID status badge.
func (s *EventStore) LatestHardwarePerHost(
	ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID,
) (map[string]*domain.HardwareCheck, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
        SELECT hc.agent_id, hc.ts, hc.mdraids_json, hc.zpools_json
        FROM hardware_checks hc
        INNER JOIN (
            SELECT agent_id, MAX(ts) AS max_ts
            FROM hardware_checks
            WHERE org_id = ? AND project_id = ?
            GROUP BY agent_id
        ) latest
          ON latest.agent_id = hc.agent_id AND latest.max_ts = hc.ts
        WHERE hc.org_id = ? AND hc.project_id = ?`,
		string(orgID), string(projectID),
		string(orgID), string(projectID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*domain.HardwareCheck{}
	for rows.Next() {
		var (
			agentID string
			tsStr   string
			mdRaw   sql.RawBytes
			zpRaw   sql.RawBytes
		)
		if err := rows.Scan(&agentID, &tsStr, &mdRaw, &zpRaw); err != nil {
			return nil, err
		}
		hc := &domain.HardwareCheck{
			OrgID:     orgID,
			ProjectID: projectID,
			AgentID:   agentID,
		}
		hc.Timestamp, _ = parseTime(tsStr)
		if len(mdRaw) > 0 {
			_ = json.Unmarshal(mdRaw, &hc.MDRaids)
		}
		if len(zpRaw) > 0 {
			_ = json.Unmarshal(zpRaw, &hc.ZPools)
		}
		out[agentID] = hc
	}
	return out, rows.Err()
}
