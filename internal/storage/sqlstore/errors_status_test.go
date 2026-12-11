// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestUpdateGroupStatus_RoundTrip(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	if err := es.IngestError(ctx, mkErrorEvent("e1", "g_status", "boom", time.Now().UTC())); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := es.UpdateGroupStatus(ctx, "org_1", "p_1", "g_status", "resolved"); err != nil {
		t.Fatalf("UpdateGroupStatus: %v", err)
	}
	g, err := es.GetErrorGroup(ctx, "org_1", "p_1", "g_status")
	if err != nil {
		t.Fatalf("GetErrorGroup: %v", err)
	}
	if g.Status != "resolved" {
		t.Fatalf("status: want resolved got %q", g.Status)
	}

	// Reopen
	if err := es.UpdateGroupStatus(ctx, "org_1", "p_1", "g_status", "open"); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	g, _ = es.GetErrorGroup(ctx, "org_1", "p_1", "g_status")
	if g.Status != "open" {
		t.Fatalf("reopen status: %q", g.Status)
	}
}

func TestListErrorGroups_FiltersByStatus(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	if err := es.IngestError(ctx, mkErrorEvent("e1", "g_open", "open", time.Now().UTC())); err != nil {
		t.Fatalf("ingest open: %v", err)
	}
	if err := es.IngestError(ctx, mkErrorEvent("e2", "g_done", "done", time.Now().UTC())); err != nil {
		t.Fatalf("ingest done: %v", err)
	}
	if err := es.UpdateGroupStatus(ctx, "org_1", "p_1", "g_done", "resolved"); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	openGroups, err := es.ListErrorGroups(ctx, domain.ErrorGroupQuery{OrgID: "org_1", Status: "open", Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(openGroups) != 1 || openGroups[0].GroupKey != "g_open" {
		t.Fatalf("open filter: %+v", openGroups)
	}
}
