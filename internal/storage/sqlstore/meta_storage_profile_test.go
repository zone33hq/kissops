// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestStorageProfileRoundTrip(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC)

	p := &domain.StorageProfile{
		Engine:     "sqlite",
		CapturedAt: at,
		Tables: []domain.TableProfile{
			{Table: "logs", RowCount: 100, DataBytes: 2048, IndexBytes: 4096},
			{Table: "alerts", RowCount: 7, DataBytes: 512, IndexBytes: 0},
		},
		TotalBytes:       6656,
		ReclaimableBytes: 1024,
	}
	if err := s.InsertStorageProfile(ctx, p); err != nil {
		t.Fatalf("InsertStorageProfile: %v", err)
	}

	got, err := s.LatestStorageProfile(ctx)
	if err != nil {
		t.Fatalf("LatestStorageProfile: %v", err)
	}
	if got == nil {
		t.Fatal("LatestStorageProfile returned nil")
	}
	if got.Engine != "sqlite" || got.TotalBytes != 6656 || got.ReclaimableBytes != 1024 {
		t.Errorf("header = %+v, want engine=sqlite total=6656 reclaimable=1024", got)
	}
	if len(got.Tables) != 2 {
		t.Fatalf("got %d tables, want 2", len(got.Tables))
	}
	// Ordered by total bytes descending: logs (6144) before alerts (512).
	if got.Tables[0].Table != "logs" || got.Tables[0].IndexBytes != 4096 {
		t.Errorf("Tables[0] = %+v, want logs with 4096 index bytes", got.Tables[0])
	}
}

func TestLatestStorageProfileEmpty(t *testing.T) {
	s, _ := newTestStore(t)
	got, err := s.LatestStorageProfile(context.Background())
	if err != nil {
		t.Fatalf("LatestStorageProfile: %v", err)
	}
	if got != nil {
		t.Errorf("got %+v, want nil when no scan has run", got)
	}
}

func TestPruneStorageProfilesCascades(t *testing.T) {
	s, db := newTestStore(t)
	ctx := context.Background()

	for _, at := range []time.Time{
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 7, 28, 19, 0, 0, 0, time.UTC),
	} {
		if err := s.InsertStorageProfile(ctx, &domain.StorageProfile{
			Engine: "sqlite", CapturedAt: at,
			Tables:     []domain.TableProfile{{Table: "logs", RowCount: 1, DataBytes: 1, IndexBytes: 1}},
			TotalBytes: 2,
		}); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	n, err := s.PruneStorageProfiles(ctx, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("PruneStorageProfiles: %v", err)
	}
	if n != 1 {
		t.Errorf("pruned %d runs, want 1", n)
	}
	var orphans int
	if err := db.SQL().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM storage_profile_tables t
		 WHERE NOT EXISTS (SELECT 1 FROM storage_profile_runs r WHERE r.id = t.run_id)
	`).Scan(&orphans); err != nil {
		t.Fatalf("orphan check: %v", err)
	}
	if orphans != 0 {
		t.Errorf("%d orphaned table rows, want 0 (cascade)", orphans)
	}
}
