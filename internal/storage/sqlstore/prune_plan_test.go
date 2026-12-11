// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestPruneChunksUseFullIndex is the guard for the per-project prune fix:
// every event index starts (org_id, project_id, …), so a chunk WHERE clause
// that filters on org_id alone makes SQLite seek on org_id and then walk the
// org's whole index range looking for rows that also match ts — 54s per
// chunk cold on a test VM (2ms with project_id in the WHERE). This asserts the
// query plan for each per-project job's exact WHERE clause names
// project_id=? in EXPLAIN QUERY PLAN's output, so a future change to a WHERE
// clause or an index that drops the project_id seek fails here instead of
// showing up as a slow prune in production.
//
// ping_events is the one org-wide (not per-project) job: before Task 3's
// idx_ping_events_org_ts, its only index was (monitor_id, ts), so the org-wide
// `org_id = ? AND ts < ?` chunk could only SCAN the whole table. This also
// asserts that job's plan names org_id=? AND ts<?, so a future change to the
// WHERE clause or the index that drops the seek fails here instead of showing
// up as a slow prune in production.
func TestPruneChunksUseFullIndex(t *testing.T) {
	es, _ := newTestEventStore(t)
	now := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	pol := domain.DefaultSelfHosted("org_1", now)
	for _, j := range pruneJobs(pol, now) {
		if j.cutoff.IsZero() {
			continue
		}
		args := []any{"org_1", "p_1", j.cutoff.Format(timeFmt)}
		want := "project_id=?"
		if !j.perProject {
			args = []any{"org_1", j.cutoff.Format(timeFmt)}
			want = "org_id=? AND ts<?"
		}
		q := "EXPLAIN QUERY PLAN SELECT rowid FROM " + j.table + " WHERE " + j.where + " LIMIT 5000"
		rows, err := es.db.SQL().QueryContext(context.Background(), q, args...)
		if err != nil {
			t.Fatalf("%s: %v", j.table, err)
		}
		var plan strings.Builder
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(detail + "\n")
		}
		rows.Close()
		if !strings.Contains(plan.String(), want) {
			t.Errorf("%s chunk does not use its full index:\n%s", j.table, plan.String())
		}
	}
}
