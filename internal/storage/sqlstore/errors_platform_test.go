// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestErrorGroupsCarryPlatformAndFilterBySource(t *testing.T) {
	events, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	mk := func(id, platform, key string) *domain.ErrorEvent {
		return &domain.ErrorEvent{ID: id, OrgID: "org_1", ProjectID: "p_1", GroupKey: key, Timestamp: now,
			Level: "error", Platform: platform, ExcType: "E", ExcValue: platform}
	}
	for _, e := range []*domain.ErrorEvent{mk("e1", "python", "g-py"), mk("e2", "javascript", "g-js"), mk("e3", "javascript", "g-js")} {
		if err := events.IngestError(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	list := func(source string) []domain.ErrorGroup {
		gs, err := events.ListErrorGroups(ctx, domain.ErrorGroupQuery{OrgID: "org_1", Source: source})
		if err != nil {
			t.Fatal(err)
		}
		return gs
	}
	if gs := list(""); len(gs) != 2 {
		t.Fatalf("all: want 2 groups, got %d", len(gs))
	}
	if gs := list("browser"); len(gs) != 1 || gs[0].GroupKey != "g-js" || gs[0].Platform != "javascript" {
		t.Fatalf("browser: got %+v", gs)
	}
	if gs := list("server"); len(gs) != 1 || gs[0].GroupKey != "g-py" || gs[0].Platform != "python" {
		t.Fatalf("server: got %+v", gs)
	}
	n, err := events.CountErrorsInWindowByPlatform(ctx, "org_1", "p_1", "javascript", now.Add(-time.Minute), now.Add(time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("browser count = %d err=%v, want 2", n, err)
	}
}
