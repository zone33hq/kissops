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

// TestListProjectReleases_UsesRecentIndex pins the access path. Without a
// (org, project, ts) index SQLite falls back to idx_error_events_group and
// walks every error row in the project — 76ms at 6k rows on the test VM,
// ~2s at the 14-day steady state.
func TestListProjectReleases_UsesRecentIndex(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	var plan string
	rows, err := db.SQL().QueryContext(context.Background(), `
		EXPLAIN QUERY PLAN
		SELECT release, MIN(ts) FROM error_events
		 WHERE org_id = 'o1' AND project_id = 'p1' AND ts >= '2026-01-01T00:00:00Z'
		   AND release IS NOT NULL AND release <> ''
		 GROUP BY release ORDER BY MIN(ts) DESC LIMIT 5`)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan: %v", err)
		}
		plan += detail + "\n"
	}
	if !strings.Contains(plan, "idx_error_events_recent") {
		t.Fatalf("release query does not use idx_error_events_recent, plan was:\n%s", plan)
	}
}

func newTestEventStore(t *testing.T) (*EventStore, *MetaStore) {
	t.Helper()
	meta, db := newTestStore(t)
	ctx := context.Background()
	if err := meta.CreateOrg(ctx, &domain.Org{ID: "org_1", Name: "x", Plan: "self_hosted", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if err := meta.CreateProject(ctx, &domain.Project{ID: "p_1", OrgID: "org_1", Slug: "web", Name: "web", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	return NewEventStore(db), meta
}

func mkErrorEvent(id, groupKey, msg string, ts time.Time) *domain.ErrorEvent {
	return &domain.ErrorEvent{
		ID:        id,
		OrgID:     "org_1",
		ProjectID: "p_1",
		GroupKey:  groupKey,
		Timestamp: ts,
		Level:     "error",
		Platform:  "python",
		Message:   msg,
		ExcType:   "KeyError",
		ExcValue:  msg,
		StackTrace: []domain.StackFrame{
			{Function: "handle", Filename: "shop/views.py", Lineno: 42},
		},
	}
}

func TestIngestError_CreatesGroupAndEvent(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	e := mkErrorEvent("evt_1", "g1", "boom", now)
	if err := es.IngestError(ctx, e); err != nil {
		t.Fatalf("IngestError: %v", err)
	}

	g, err := es.GetErrorGroup(ctx, "org_1", "p_1", "g1")
	if err != nil {
		t.Fatalf("GetErrorGroup: %v", err)
	}
	if g.EventCount != 1 {
		t.Fatalf("EventCount: want 1, got %d", g.EventCount)
	}
	if !g.FirstSeen.Equal(now) || !g.LastSeen.Equal(now) {
		t.Fatalf("FirstSeen/LastSeen: %+v", g)
	}
}

func TestIngestError_AggregatesIntoSameGroup(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	t1 := t0.Add(5 * time.Minute)

	if err := es.IngestError(ctx, mkErrorEvent("evt_1", "g1", "boom", t0)); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := es.IngestError(ctx, mkErrorEvent("evt_2", "g1", "boom", t1)); err != nil {
		t.Fatalf("second: %v", err)
	}

	g, err := es.GetErrorGroup(ctx, "org_1", "p_1", "g1")
	if err != nil {
		t.Fatalf("GetErrorGroup: %v", err)
	}
	if g.EventCount != 2 {
		t.Fatalf("EventCount: want 2, got %d", g.EventCount)
	}
	if !g.FirstSeen.Equal(t0) || !g.LastSeen.Equal(t1) {
		t.Fatalf("seen timestamps: %+v", g)
	}
}

func TestIngestError_IsIdempotentByEventID(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	e := mkErrorEvent("evt_1", "g1", "boom", time.Now().UTC())

	if err := es.IngestError(ctx, e); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := es.IngestError(ctx, e); err != nil {
		t.Fatalf("second (replay): %v", err)
	}
	g, _ := es.GetErrorGroup(ctx, "org_1", "p_1", "g1")
	if g.EventCount != 1 {
		t.Fatalf("replay must not double-count, got %d", g.EventCount)
	}
}

func TestIngestError_TitleFallsBackToExcValue(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	e := &domain.ErrorEvent{
		ID:        "evt_1",
		OrgID:     "org_1",
		ProjectID: "p_1",
		GroupKey:  "g1",
		Timestamp: time.Now().UTC(),
		Level:     "error",
		ExcType:   "KeyError",
		ExcValue:  "order abc missing",
		Message:   "",
	}
	if err := es.IngestError(ctx, e); err != nil {
		t.Fatalf("IngestError: %v", err)
	}
	g, err := es.GetErrorGroup(ctx, "org_1", "p_1", "g1")
	if err != nil {
		t.Fatalf("GetErrorGroup: %v", err)
	}
	want := "KeyError: order abc missing"
	if g.Title != want {
		t.Fatalf("title: want %q got %q", want, g.Title)
	}
}

// TestCountErrorsInWindow_IsOrgScoped guards the count the ErrorSpike trigger
// and the project "first event" banner both read. It keyed on project_id
// alone, so a project id belonging to another org returned that org's counts.
func TestCountErrorsInWindow_IsOrgScoped(t *testing.T) {
	es, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := meta.CreateOrg(ctx, &domain.Org{ID: "org_2", Name: "other", Plan: "self_hosted", CreatedAt: now}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if err := meta.CreateProject(ctx, &domain.Project{ID: "p_2", OrgID: "org_2", Slug: "web", Name: "web", CreatedAt: now}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	ev := &domain.ErrorEvent{
		ID: "e_1", OrgID: "org_1", ProjectID: "p_1",
		Timestamp: now.Add(-time.Minute), Level: "error",
		ExcType: "ValueError", ExcValue: "boom", GroupKey: "gk_1",
	}
	if err := es.IngestError(ctx, ev); err != nil {
		t.Fatalf("IngestError: %v", err)
	}

	since, until := now.Add(-time.Hour), now.Add(time.Hour)
	if n, err := es.CountErrorsInWindow(ctx, "org_1", "p_1", since, until); err != nil || n != 1 {
		t.Fatalf("owning org got n=%d err=%v, want 1", n, err)
	}
	if n, err := es.CountErrorsInWindow(ctx, "org_2", "p_1", since, until); err != nil || n != 0 {
		t.Fatalf("org_2 counted %d of org_1's errors (err=%v), want 0", n, err)
	}
}
