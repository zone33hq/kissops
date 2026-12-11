// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// seedBackupSizes writes one report per size, oldest first, one hour apart.
func seedBackupSizes(t *testing.T, s *BackupStore, project domain.ProjectID, source string, sizes ...int64) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	for i, size := range sizes {
		if _, err := s.IngestReport(ctx, &domain.BackupReport{
			OrgID: "o1", ProjectID: project, Source: source,
			Format: "text", Body: "ok", SizeBytes: size,
			Timestamp: base.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatalf("IngestReport: %v", err)
		}
	}
}

func newBackupStore(t *testing.T) *BackupStore {
	t.Helper()
	db := openTestDB(t)
	t.Cleanup(func() { db.Close() })
	return NewBackupStore(db)
}

// The failure this exists for: "le dump qui passe de 145 MB à 2 MB". The job
// still runs and still reports on time, so BackupLate never fires.
func TestListShrunkBackups_CatchesTheCollapse(t *testing.T) {
	s := newBackupStore(t)
	seedBackupSizes(t, s, "p1", "postgres-nightly",
		145_000_000, 146_000_000, 144_000_000, 147_000_000, 2_000_000)

	got, err := s.ListShrunkBackups(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListShrunkBackups: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d shrunk sources, want 1: %+v", len(got), got)
	}
	if got[0].Source != "postgres-nightly" || got[0].ProjectID != "p1" {
		t.Fatalf("wrong source: %+v", got[0])
	}
	if got[0].LatestBytes != 2_000_000 {
		t.Errorf("LatestBytes = %d, want 2000000", got[0].LatestBytes)
	}
	if got[0].MedianBytes < 144_000_000 || got[0].MedianBytes > 147_000_000 {
		t.Errorf("MedianBytes = %d, want the recent norm", got[0].MedianBytes)
	}
}

func TestListShrunkBackups_IgnoresHealthySources(t *testing.T) {
	s := newBackupStore(t)
	// Normal drift, including a dip that stays above half.
	seedBackupSizes(t, s, "p1", "media-weekly",
		80_000_000, 88_000_000, 79_000_000, 91_000_000, 60_000_000)
	// Growing, which is the usual shape.
	seedBackupSizes(t, s, "p1", "postgres-nightly",
		100, 120, 130, 140, 160)

	got, err := s.ListShrunkBackups(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListShrunkBackups: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("healthy sources flagged as shrunk: %+v", got)
	}
}

// A source on its second run has no norm to compare against. Alerting there
// would train people to ignore the alert that matters.
func TestListShrunkBackups_NeedsEnoughHistory(t *testing.T) {
	s := newBackupStore(t)
	seedBackupSizes(t, s, "p1", "new-source", 145_000_000, 1_000)

	got, err := s.ListShrunkBackups(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListShrunkBackups: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("fired on a source with no history: %+v", got)
	}
}

// One anomalous run must not move the baseline, which is why the comparison is
// against the median and not the mean. The 1 KB blip in the history below would
// pull a mean down to ~75 MB, putting the 3 MB collapse comfortably above half
// of it — the real failure, hidden by one earlier glitch.
func TestListShrunkBackups_MedianResistsOneOutlier(t *testing.T) {
	s := newBackupStore(t)
	seedBackupSizes(t, s, "p1", "postgres-nightly",
		100_000_000, 1_000, 100_000_000, 100_000_000, 100_000_000, 3_000_000)

	got, err := s.ListShrunkBackups(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListShrunkBackups: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("a single tiny run in the history hid the collapse: %+v", got)
	}
}

// Sources are independent: one collapsing must not implicate another.
func TestListShrunkBackups_PerSource(t *testing.T) {
	s := newBackupStore(t)
	seedBackupSizes(t, s, "p1", "a", 100_000, 100_000, 100_000, 100_000, 1_000)
	seedBackupSizes(t, s, "p1", "b", 100_000, 100_000, 100_000, 100_000, 100_000)
	seedBackupSizes(t, s, "p2", "a", 100_000, 100_000, 100_000, 100_000, 100_000)

	got, err := s.ListShrunkBackups(context.Background(), "o1")
	if err != nil {
		t.Fatalf("ListShrunkBackups: %v", err)
	}
	if len(got) != 1 || got[0].Source != "a" || got[0].ProjectID != "p1" {
		t.Fatalf("got %+v, want only p1/a", got)
	}
}

func TestMedianInt64(t *testing.T) {
	cases := []struct {
		in   []int64
		want int64
	}{
		{[]int64{5, 1, 3}, 3},
		{[]int64{4, 1, 3, 2}, 2}, // lower middle on an even count
		{[]int64{7}, 7},
		{nil, 0},
	}
	for _, tc := range cases {
		if got := medianInt64(tc.in); got != tc.want {
			t.Errorf("medianInt64(%v) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestBackupSweepsAreOrgScoped covers the two backup reads the alerting
// triggers call once per org per tick. Both used to return every row on the
// instance, with BackupLate and BackupShrunk discarding the other orgs' rows
// in Go — so the filter that kept tenants apart lived in the caller, and the
// scan cost was paid N times over.
func TestBackupSweepsAreOrgScoped(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewBackupStore(db)
	base := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	// Org A: a source that collapsed, plus a schedule with no report at all.
	for i, size := range []int64{145_000_000, 146_000_000, 144_000_000, 147_000_000, 2_000_000} {
		if _, err := s.IngestReport(ctx, &domain.BackupReport{
			OrgID: "o_a", ProjectID: "p_a", Source: "postgres-nightly",
			Format: "text", Body: "ok", SizeBytes: size,
			Timestamp: base.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatalf("IngestReport: %v", err)
		}
	}
	if err := s.UpsertSchedule(ctx, &domain.BackupSchedule{
		OrgID: "o_a", ProjectID: "p_a", Source: "postgres-nightly",
		ExpectedEvery: 24 * time.Hour, GraceWindow: time.Hour,
	}); err != nil {
		t.Fatalf("UpsertSchedule: %v", err)
	}

	now := base.Add(30 * 24 * time.Hour)

	if got, err := s.ListShrunkBackups(ctx, "o_b"); err != nil || len(got) != 0 {
		t.Errorf("ListShrunkBackups leaked %d of org A's sources to org B (err=%v)", len(got), err)
	}
	if got, err := s.ListLateBackups(ctx, "o_b", now); err != nil || len(got) != 0 {
		t.Errorf("ListLateBackups leaked %d of org A's schedules to org B (err=%v)", len(got), err)
	}

	// The owning org still sees both.
	if got, err := s.ListShrunkBackups(ctx, "o_a"); err != nil || len(got) != 1 {
		t.Errorf("ListShrunkBackups returned %d to the owning org (err=%v), want 1", len(got), err)
	}
	if got, err := s.ListLateBackups(ctx, "o_a", now); err != nil || len(got) != 1 {
		t.Errorf("ListLateBackups returned %d to the owning org (err=%v), want 1", len(got), err)
	}
}
