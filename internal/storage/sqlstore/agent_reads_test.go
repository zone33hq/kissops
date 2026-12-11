// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestGetGroupByKey(t *testing.T) {
	meta, db := newTestStore(t)
	es := NewEventStore(db)
	ctx := context.Background()
	createOrgAndProject(t, meta, "org_a", "pa")
	if err := meta.CreateProject(ctx, &domain.Project{ID: "pb", OrgID: "org_a", Slug: "pb", Name: "pb", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	// Same normalized payload in two projects: same group key twice.
	insertErrorEvent(t, es, "org_a", "pa", now.Add(-2*time.Hour))
	insertErrorEvent(t, es, "org_a", "pb", now.Add(-time.Hour))

	g, err := es.GetGroupByKey(ctx, "org_a", "g_org_a", []domain.ProjectID{"pa", "pb"})
	if err != nil || g.ProjectID != "pb" {
		t.Fatalf("both projects: got %+v, %v; want the most recently seen (pb)", g, err)
	}
	g, err = es.GetGroupByKey(ctx, "org_a", "g_org_a", []domain.ProjectID{"pa"})
	if err != nil || g.ProjectID != "pa" {
		t.Fatalf("restricted to pa: got %+v, %v", g, err)
	}
	if _, err := es.GetGroupByKey(ctx, "org_a", "g_org_a", nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("no projects: err = %v, want ErrNotFound", err)
	}
	if _, err := es.GetGroupByKey(ctx, "org_a", "g_missing", []domain.ProjectID{"pa"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown key: err = %v, want ErrNotFound", err)
	}
}

func TestContextLogsFiltersCategory(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)
	base := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	var batch []domain.LogEvent
	for i, cat := range []string{"app", "audit", "app", "audit"} {
		batch = append(batch, domain.LogEvent{
			OrgID: "o1", ProjectID: "p1", Category: cat, Source: "web-1", Level: "info",
			Timestamp: base.Add(time.Duration(i) * time.Second), Raw: []byte(cat),
		})
	}
	if err := s.IngestLogs(ctx, batch); err != nil {
		t.Fatal(err)
	}
	q := domain.ContextQuery{OrgID: "o1", ProjectID: "p1", Source: "web-1", Around: base.Add(2 * time.Second)}
	all, err := s.ContextLogs(ctx, q)
	if err != nil || len(all) != 4 {
		t.Fatalf("no category: %d rows, %v; want 4", len(all), err)
	}
	q.Category = "app"
	apps, err := s.ContextLogs(ctx, q)
	if err != nil || len(apps) != 2 {
		t.Fatalf("category app: %d rows, %v; want 2", len(apps), err)
	}
	for _, r := range apps {
		if r.Category != "app" {
			t.Fatalf("category app returned a %s row", r.Category)
		}
	}
}
