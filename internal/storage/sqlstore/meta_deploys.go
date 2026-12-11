// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// RecordDeploy stores one deploy marker. An empty d.ID is filled in; Release
// is stored as given (it may be empty, ListProjectReleases then shows the row
// as "deploy"). Rows are never updated or deleted by the app.
func (s *MetaStore) RecordDeploy(ctx context.Context, d *domain.Deploy) error {
	if d.ID == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		d.ID = "dpl_" + hex.EncodeToString(b)
	}
	_, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO deploys (id, org_id, project_id, release, deployed_at)
		 VALUES (?, ?, ?, ?, ?)`,
		d.ID, string(d.OrgID), string(d.ProjectID), d.Release,
		d.DeployedAt.UTC().Format(timeFmt))
	return err
}

// ExtendProjectSnooze sets the project's snoozed_until to `until`, but only
// when it is currently unset or earlier: a deploy script can lengthen a
// snooze, never shorten one an operator set. The comparison lives in the
// UPDATE itself so two concurrent callers cannot undo each other. Timestamps
// are fixed-width text in timeFmt, so the string comparison is chronological
// on both SQLite and Postgres. An unknown org/project updates nothing.
func (s *MetaStore) ExtendProjectSnooze(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, until time.Time) error {
	u := until.UTC().Format(timeFmt)
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE projects SET snoozed_until = ?
		 WHERE org_id = ? AND id = ? AND (snoozed_until IS NULL OR snoozed_until < ?)`,
		u, string(orgID), string(projectID), u)
	return err
}
