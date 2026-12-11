// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestPrune_HonoursArchiveFloor(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "cron", now)

	var batch []domain.LogEvent
	for _, age := range []time.Duration{40 * 24 * time.Hour, 35 * 24 * time.Hour, 20 * 24 * time.Hour, time.Hour} {
		batch = append(batch, domain.LogEvent{OrgID: orgID, ProjectID: projectID, Category: "audit", Timestamp: now.Add(-age), Level: "info", Raw: []byte("x")})
	}
	if err := es.IngestLogs(ctx, batch); err != nil {
		t.Fatal(err)
	}
	pol := domain.DefaultSelfHosted(orgID, now) // AuditLogDays 30
	// Floor at 36 days ago: the 40d and 35d rows... 35d is after the floor,
	// 40d is before. Without the floor both 40d and 35d would go (older than
	// 30d). With it, only 40d goes.
	pol.ArchiveFloors = map[string]time.Time{"audit": now.Add(-36 * 24 * time.Hour)}
	if _, err := es.Prune(ctx, pol, now); err != nil {
		t.Fatal(err)
	}
	rows, _ := es.SearchLogs(ctx, domain.LogQuery{OrgID: orgID, ProjectID: projectID, Category: "audit", Limit: 10})
	if len(rows) != 3 {
		t.Fatalf("want 3 rows (35d, 20d, 1h) got %d", len(rows))
	}
	// Floor after the cutoff has no effect: normal retention applies.
	pol.ArchiveFloors = map[string]time.Time{"audit": now.Add(-10 * 24 * time.Hour)}
	if _, err := es.Prune(ctx, pol, now); err != nil {
		t.Fatal(err)
	}
	rows, _ = es.SearchLogs(ctx, domain.LogQuery{OrgID: orgID, ProjectID: projectID, Category: "audit", Limit: 10})
	if len(rows) != 2 {
		t.Fatalf("want 2 rows (20d, 1h) got %d", len(rows))
	}
}
