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

func seedLogsForArchive(t *testing.T, ctx context.Context, es *EventStore, orgID domain.OrgID, projectID domain.ProjectID) {
	t.Helper()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	var batch []domain.LogEvent
	add := func(cat string, hour int, minute int, raw string) {
		batch = append(batch, domain.LogEvent{OrgID: orgID, ProjectID: projectID, Category: cat,
			Timestamp: day.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute), Level: "info", Source: "t", Raw: []byte(raw)})
	}
	add("audit", 9, 5, "a1")
	add("audit", 9, 40, "a2")
	add("audit", 11, 1, "a3") // hour 10 is empty
	add("access", 9, 2, "x1")
	add("app", 9, 3, "p1")
	add("audit", 12, 30, "a4") // inside the seal lag at asOf 13:30
	if err := es.IngestLogs(ctx, batch); err != nil {
		t.Fatal(err)
	}
}

func TestStreamLogsForHour_OrderedAndBounded(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 9, 10, 13, 30, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "cron", now)
	seedLogsForArchive(t, ctx, es, orgID, projectID)

	p := domain.HourPartition{OrgID: orgID, ProjectID: projectID, Category: "audit", Day: time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC), Hour: 9}
	var got []string
	err := es.StreamLogsForHour(ctx, p, func(e domain.LogEvent) error {
		got = append(got, string(e.Raw))
		return nil
	})
	if err != nil || len(got) != 2 || got[0] != "a1" || got[1] != "a2" {
		t.Fatalf("stream: %v %v", got, err)
	}
}

func TestNextLogAt_SeeksFirstRowAtOrAfter(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 9, 10, 13, 30, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "cron", now)
	seedLogsForArchive(t, ctx, es, orgID, projectID) // audit 09:05, 09:40, 11:01, 12:30; access 09:02; app 09:03
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		cat  string
		at   time.Time
		want time.Time
		ok   bool
	}{
		{"zero cursor lands on the oldest row", "audit", time.Time{}, day.Add(9*time.Hour + 5*time.Minute), true},
		{"inclusive bound", "audit", day.Add(9*time.Hour + 40*time.Minute), day.Add(9*time.Hour + 40*time.Minute), true},
		{"jumps the empty hour 10", "audit", day.Add(10 * time.Hour), day.Add(11*time.Hour + 1*time.Minute), true},
		{"category isolated", "access", day.Add(9*time.Hour + 3*time.Minute), time.Time{}, false},
		{"past the last row", "audit", day.Add(13 * time.Hour), time.Time{}, false},
	}
	for _, c := range cases {
		got, ok, err := es.NextLogAt(ctx, orgID, projectID, c.cat, c.at)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if ok != c.ok || !got.Equal(c.want) {
			t.Fatalf("%s: got (%v, %v) want (%v, %v)", c.name, got, ok, c.want, c.ok)
		}
	}
	// Another project's rows are invisible.
	if _, ok, _ := es.NextLogAt(ctx, orgID, "p_other", "audit", time.Time{}); ok {
		t.Fatal("seek crossed into another project")
	}
}

// TestNextLogAt_UsesRecentIndex: the whole point of the seek is that it never
// scans. A plan without idx_logs_recent, or with a temp b-tree for the ORDER
// BY, is the GROUP BY bug coming back.
func TestNextLogAt_UsesRecentIndex(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()
	rows, err := db.SQL().QueryContext(context.Background(), `EXPLAIN QUERY PLAN `+NextLogAtQuery,
		"o1", "p1", "audit", "2026-09-10T00:00:00.000000000Z")
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan: %v", err)
		}
		plan += detail + "\n"
	}
	if !strings.Contains(plan, "idx_logs_recent") || strings.Contains(plan, "TEMP B-TREE") {
		t.Fatalf("NextLogAt must be a seek on idx_logs_recent, plan was:\n%s", plan)
	}
}
