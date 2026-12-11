// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func ev(level, site, msg string, at time.Time) domain.InstanceEvent {
	return domain.InstanceEvent{Level: level, Site: site, Msg: msg, At: at, Attrs: map[string]string{"k": "v"}}
}

func TestInstanceEventsRoundTripNewestFirst(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

	if err := s.RecordInstanceEvents(ctx, []domain.InstanceEvent{
		ev("WARN", "a.go:1", "first", now.Add(-2*time.Hour)),
		ev("ERROR", "b.go:2", "second", now.Add(-time.Hour)),
	}, now); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListInstanceEvents(ctx, now, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Msg != "second" || got[1].Msg != "first" {
		t.Fatalf("got %+v, want second then first", got)
	}
	if got[0].Repeats != 1 || got[0].Attrs["k"] != "v" || got[0].ID == "" || !got[0].LastAt.Equal(got[0].At) {
		t.Fatalf("row not round-tripped: %+v", got[0])
	}
	errs, err := s.ListInstanceEvents(ctx, now, "ERROR")
	if err != nil || len(errs) != 1 || errs[0].Msg != "second" {
		t.Fatalf("level filter: got %+v, %v", errs, err)
	}
}

// Review focus 2: an error loop is one row, not 200.
func TestInstanceEventsCoalesceWithinWindow(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

	var batch []domain.InstanceEvent
	for i := 0; i < 50; i++ {
		batch = append(batch, ev("ERROR", "loop.go:9", "prune failed", now.Add(time.Duration(i)*time.Second)))
	}
	if err := s.RecordInstanceEvents(ctx, batch, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, _ := s.ListInstanceEvents(ctx, now.Add(time.Minute), "")
	if len(got) != 1 || got[0].Repeats != 50 || !got[0].LastAt.Equal(now.Add(49*time.Second)) || !got[0].At.Equal(now) {
		t.Fatalf("got %+v, want one row with repeats=50, At=first, LastAt=last", got)
	}

	// Outside the window: a new row.
	later := now.Add(49*time.Second + domain.InstanceEventsCoalesce + time.Second)
	if err := s.RecordInstanceEvents(ctx, []domain.InstanceEvent{ev("ERROR", "loop.go:9", "prune failed", later)}, later); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListInstanceEvents(ctx, later, ""); len(got) != 2 {
		t.Fatalf("after the window: %d rows, want 2", len(got))
	}
}

// A batch can arrive out of order: the writer coalesces records from
// concurrent goroutines, so a newer occurrence can be processed before an
// older one that falls in the same coalescing window. The merged row must
// still end up with At = the oldest occurrence and LastAt = the newest one,
// whichever order they were recorded in.
func TestInstanceEventsMergeOutOfOrderKeepsExtremes(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	anchor := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	older := anchor.Add(-30 * time.Second)
	newer := anchor

	// Newer processed first, older second — the reverse of arrival order.
	if err := s.RecordInstanceEvents(ctx, []domain.InstanceEvent{ev("ERROR", "x.go:1", "boom", newer)}, newer); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordInstanceEvents(ctx, []domain.InstanceEvent{ev("ERROR", "x.go:1", "boom", older)}, newer); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListInstanceEvents(ctx, newer, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Repeats != 2 {
		t.Fatalf("got %+v, want one row with repeats=2", got)
	}
	if !got[0].At.Equal(older) {
		t.Fatalf("At = %v, want %v (the older occurrence)", got[0].At, older)
	}
	if !got[0].LastAt.Equal(newer) {
		t.Fatalf("LastAt = %v, want %v (the newer occurrence)", got[0].LastAt, newer)
	}
}

func TestInstanceEventsTrimToKeepAndMaxAge(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

	old := ev("ERROR", "old.go:1", "ancient", now.Add(-domain.InstanceEventsMaxAge-time.Hour))
	var batch []domain.InstanceEvent
	batch = append(batch, old)
	for i := 0; i < domain.InstanceEventsKeep+20; i++ {
		batch = append(batch, ev("WARN", fmt.Sprintf("s.go:%d", i), "distinct", now.Add(-time.Duration(i)*time.Minute)))
	}
	if err := s.RecordInstanceEvents(ctx, batch, now); err != nil {
		t.Fatal(err)
	}
	got, _ := s.ListInstanceEvents(ctx, now, "")
	if len(got) != domain.InstanceEventsKeep {
		t.Fatalf("%d rows, want %d", len(got), domain.InstanceEventsKeep)
	}
	for _, e := range got {
		if e.Msg == "ancient" {
			t.Fatal("a row older than 30 days survived")
		}
	}
	var n int
	if err := s.db.Sys().QueryRowContext(ctx, `SELECT count(*) FROM instance_events`).Scan(&n); err != nil || n != domain.InstanceEventsKeep {
		t.Fatalf("table holds %d rows (%v), want exactly %d: the trim must delete, not just hide", n, err, domain.InstanceEventsKeep)
	}
}

func TestCountInstanceErrorsSince(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	_ = s.RecordInstanceEvents(ctx, []domain.InstanceEvent{
		ev("ERROR", "a.go:1", "e1", now.Add(-3*time.Hour)),
		ev("ERROR", "b.go:1", "e2", now.Add(-time.Hour)),
		ev("WARN", "c.go:1", "w1", now.Add(-time.Minute)),
	}, now)
	if n, err := s.CountInstanceErrorsSince(ctx, now.Add(-2*time.Hour), now); err != nil || n != 1 {
		t.Fatalf("since 2h ago: %d, %v; want 1 (warnings never count)", n, err)
	}
	if n, _ := s.CountInstanceErrorsSince(ctx, time.Time{}, now); n != 2 {
		t.Fatalf("since zero: %d, want 2", n)
	}
}
