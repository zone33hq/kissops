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

func seedLogs(t *testing.T, s *EventStore, n int, ts time.Time, body string) {
	t.Helper()
	events := make([]domain.LogEvent, 0, n)
	for i := 0; i < n; i++ {
		events = append(events, domain.LogEvent{
			OrgID: "o1", ProjectID: "p1", Category: "app",
			Timestamp: ts, Raw: []byte(body),
		})
	}
	if err := s.IngestLogs(context.Background(), events); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}
}

func countLogs(t *testing.T, db *DB) int {
	t.Helper()
	var n int
	if err := db.SQL().QueryRowContext(context.Background(),
		`SELECT count(*) FROM logs`).Scan(&n); err != nil {
		t.Fatalf("count logs: %v", err)
	}
	return n
}

// Prune deletes in batches of pruneChunkSize now, so the loop has to run to
// exhaustion or rows silently survive their retention window. Seeds more than
// two full chunks plus a remainder so a single-batch or off-by-one loop fails.
func TestPrune_ChunkedDeleteRemovesEveryRowPastCutoff(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	s := NewEventStore(db)
	// Prune now runs one chunked DELETE per project (orgProjectIDs), so o1/p1
	// must exist in the projects table for the logs job to find any rows.
	createOrgAndProject(t, meta, "o1", "p1")

	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	// pruneChunkSize is a var (TestPruneChunksToCompletion in prune_test.go
	// shrinks it to exercise the loop cheaply), so this can no longer be a
	// const — it's still fixed for the life of this test.
	oldRows := 2*pruneChunkSize + 137
	const freshRows = 3

	seedLogs(t, s, oldRows, now.Add(-30*24*time.Hour), "old")
	seedLogs(t, s, freshRows, now.Add(-1*time.Hour), "fresh")

	n, err := s.Prune(ctx, domain.RetentionPolicy{OrgID: "o1", AppLogDays: 7}, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != int64(oldRows) {
		t.Fatalf("pruned %d rows, want %d", n, oldRows)
	}
	if got := countLogs(t, db); got != freshRows {
		t.Fatalf("%d rows left, want %d — rows inside the retention window must survive", got, freshRows)
	}
}

// Shutdown lands mid-prune sooner or later. When it does, Prune must report
// what it managed to delete and return without an error: the pruner logs its
// return value, and a daily "prune failed" on every restart trains operators
// to ignore the line that matters.
func TestPrune_CancelledContextReportsPartialWithoutError(t *testing.T) {
	meta, db := newTestStore(t)
	defer db.Close()
	s := NewEventStore(db)
	createOrgAndProject(t, meta, "o1", "p1")

	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	seedLogs(t, s, 10, now.Add(-30*24*time.Hour), "old")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	n, err := s.Prune(ctx, domain.RetentionPolicy{OrgID: "o1", AppLogDays: 7}, now)
	if err != nil {
		t.Fatalf("cancelled prune returned %v, want nil — shutdown is not a failure", err)
	}
	if n != 0 {
		t.Fatalf("pruned %d rows under a cancelled context, want 0", n)
	}
	if got := countLogs(t, db); got != 10 {
		t.Fatalf("%d rows left, want 10 — the next run must still find them", got)
	}
}

// The old fixed incremental_vacuum(2000) budget reclaimed ~8 MB per run
// regardless of how much the prune had just deleted, which is why the deployed
// instance sat on a ~100 MB freelist. reclaimFreePages loops until there is
// less than one chunk left to give back.
//
// Reclamation lives in Compact, which the retention worker calls once after
// every org's Prune, so the pages freed by all of them are eligible in the
// same pass. The pairing is what this test exercises.
func TestCompact_ReclaimsFreePagesAfterLargeDelete(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	s := NewEventStore(db)
	// Without a project row, Prune's per-project logs job finds no projects
	// and deletes nothing, which would make the freelist assertion below
	// pass for the wrong reason (nothing freed, so nothing to reclaim).
	createOrgAndProject(t, meta, "o1", "p1")

	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	// ~8 MB of payload so the delete frees comfortably more than one
	// vacuumChunkPages worth of pages at any plausible page size.
	seedLogs(t, s, 4000, now.Add(-30*24*time.Hour), strings.Repeat("x", 2048))

	if _, err := s.Prune(ctx, domain.RetentionPolicy{OrgID: "o1", AppLogDays: 7}, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if _, err := s.Compact(ctx, now); err != nil {
		t.Fatalf("Compact: %v", err)
	}

	var free int64
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
		t.Fatalf("freelist_count: %v", err)
	}
	if free >= vacuumChunkPages {
		t.Fatalf("freelist_count = %d after compact, want < %d — reclaim stopped early", free, vacuumChunkPages)
	}
}

// reclaimFreePages must not spin its full chunk budget on a database that
// cannot give pages back (auto_vacuum=NONE, i.e. any file created before we
// started setting INCREMENTAL). It detects the lack of progress and returns.
func TestReclaimFreePages_StopsWhenNoProgress(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	if _, err := db.SQL().ExecContext(ctx, `PRAGMA auto_vacuum=NONE`); err != nil {
		t.Fatalf("set auto_vacuum: %v", err)
	}
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	seedLogs(t, s, 2000, now.Add(-30*24*time.Hour), strings.Repeat("x", 2048))
	if _, err := s.deleteChunked(ctx, "logs", `ts < ?`,
		now.Add(-7*24*time.Hour).Format(timeFmt)); err != nil {
		t.Fatalf("deleteChunked: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- s.db.Dialect().Reclaim(ctx, s.db.Raw()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reclaimFreePages: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("reclaimFreePages did not return — it is spinning on a database that cannot reclaim")
	}
}
