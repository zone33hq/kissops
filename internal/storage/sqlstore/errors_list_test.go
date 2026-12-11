// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestListErrorGroups_OrdersByLastSeenDesc(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	t1 := t0.Add(time.Minute)

	if err := es.IngestError(ctx, mkErrorEvent("e1", "g_old", "old", t0)); err != nil {
		t.Fatalf("ingest old: %v", err)
	}
	if err := es.IngestError(ctx, mkErrorEvent("e2", "g_new", "new", t1)); err != nil {
		t.Fatalf("ingest new: %v", err)
	}

	groups, err := es.ListErrorGroups(ctx, domain.ErrorGroupQuery{OrgID: "org_1", Limit: 10})
	if err != nil {
		t.Fatalf("ListErrorGroups: %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("want 2 groups, got %d", len(groups))
	}
	if groups[0].GroupKey != "g_new" {
		t.Fatalf("want g_new first (most recent), got %s", groups[0].GroupKey)
	}
}

func TestListErrorGroups_FiltersBySearch(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := es.IngestError(ctx, mkErrorEvent("e1", "g_a", "first", now)); err != nil {
		t.Fatalf("ingest a: %v", err)
	}
	// Distinct ExcType so the second group has a different title.
	e2 := mkErrorEvent("e2", "g_b", "second", now)
	e2.ExcType = "ValueError"
	if err := es.IngestError(ctx, e2); err != nil {
		t.Fatalf("ingest b: %v", err)
	}

	got, err := es.ListErrorGroups(ctx, domain.ErrorGroupQuery{OrgID: "org_1", Search: "Value", Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 1 || got[0].GroupKey != "g_b" {
		t.Fatalf("search filter: %+v", got)
	}
}

func TestListErrorEvents_FilterByGroup(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	for i := 0; i < 3; i++ {
		if err := es.IngestError(ctx, mkErrorEvent("evt_"+string(rune('a'+i)), "g1", "m", t0.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatalf("ingest %d: %v", i, err)
		}
	}
	if err := es.IngestError(ctx, mkErrorEvent("evt_z", "g2", "m", t0)); err != nil {
		t.Fatalf("ingest other: %v", err)
	}

	events, err := es.ListErrorEvents(ctx, domain.ErrorEventQuery{
		OrgID: "org_1", ProjectID: "p_1", GroupKey: "g1", Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListErrorEvents: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("want 3 events for g1, got %d", len(events))
	}
	for _, e := range events {
		if e.GroupKey != "g1" {
			t.Fatalf("leaked event from %s", e.GroupKey)
		}
	}
}
