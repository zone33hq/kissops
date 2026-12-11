// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestSealedHour(t *testing.T) {
	now := time.Date(2026, 9, 10, 13, 30, 0, 0, time.UTC) // horizon 12:00 with a 1h lag
	cases := []struct {
		ts     time.Time
		hour   time.Time
		sealed bool
	}{
		{now.Add(-3 * time.Hour), time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC), true},
		{time.Date(2026, 9, 10, 11, 59, 0, 0, time.UTC), time.Date(2026, 9, 10, 11, 0, 0, 0, time.UTC), true}, // closes 12:00 = horizon
		{time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC), time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC), false},
	}
	for _, c := range cases {
		h, s := SealedHour(c.ts, now, time.Hour)
		if !h.Equal(c.hour) || s != c.sealed {
			t.Fatalf("SealedHour(%v) = %v %v, want %v %v", c.ts, h, s, c.hour, c.sealed)
		}
	}
}

func TestFloor_FromCursor(t *testing.T) {
	ctx := context.Background()
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	now := day.Add(13*time.Hour + 30*time.Minute)
	p9 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	p11 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 11}
	p12 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 12}
	src.add(p9, 2)
	src.add(p11, 1)
	src.add(p12, 1)

	// No manifest row: the floor is the oldest sealed hour.
	start, ok, err := Floor(ctx, src, src, "o1", "p1", "audit", now, time.Hour)
	if err != nil || !ok || !start.Equal(p9.Start()) {
		t.Fatalf("no cursor: %v %v %v", start, ok, err)
	}
	// Hour 9 archived: the seek jumps empty hour 10 and lands on 11.
	_ = src.RecordArchiveObject(ctx, &domain.ArchiveObject{HourPartition: p9})
	start, ok, _ = Floor(ctx, src, src, "o1", "p1", "audit", now, time.Hour)
	if !ok || !start.Equal(p11.Start()) {
		t.Fatalf("after 9: %v %v", start, ok)
	}
	// Hour 11 archived: only hour 12 is left and it is not sealed.
	_ = src.RecordArchiveObject(ctx, &domain.ArchiveObject{HourPartition: p11})
	if _, ok, _ = Floor(ctx, src, src, "o1", "p1", "audit", now, time.Hour); ok {
		t.Fatal("an unsealed hour is not a floor")
	}
}

func TestFloor_SeekErrorIsReturned(t *testing.T) {
	src := newMemSource()
	src.seekErr = context.DeadlineExceeded
	if _, _, err := Floor(context.Background(), src, src, "o1", "p1", "audit", time.Now(), time.Hour); err == nil {
		t.Fatal("a failed seek must be an error, never 'up to date'")
	}
}
