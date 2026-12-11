// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestRecordAndLastPing(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewEventStore(db)

	now := time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC)
	mon := &domain.PingMonitor{
		ID: "mon1", OrgID: "o1", ProjectID: "p1", Name: "nightly",
		Kind: "cron", Token: "t1",
		ExpectedEvery: time.Hour, GraceWindow: 5 * time.Minute,
		CreatedAt: now,
	}
	if err := m.UpsertPingMonitor(ctx, mon); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPing(ctx, &domain.PingEvent{
		OrgID: "o1", MonitorID: "mon1", Timestamp: now, Status: "ok", DurationMS: 123,
	}); err != nil {
		t.Fatalf("RecordPing: %v", err)
	}
	last, err := s.LastPing(ctx, "o1", "mon1")
	if err != nil || last == nil {
		t.Fatalf("LastPing: %v got=%v", err, last)
	}
	if last.DurationMS != 123 || last.Status != "ok" {
		t.Fatalf("mismatch: %+v", last)
	}
	later := now.Add(30 * time.Minute)
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "mon1", Timestamp: later, Status: "ok"})
	last, _ = s.LastPing(ctx, "o1", "mon1")
	if !last.Timestamp.Equal(later) {
		t.Fatalf("LastPing not updated: %v", last.Timestamp)
	}
}

func TestListPingEventsSince(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewEventStore(db)

	t0 := time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC)
	mon := &domain.PingMonitor{
		ID: "mon1", OrgID: "o1", ProjectID: "p1", Name: "api",
		Kind: "uptime", Token: "t1",
		ExpectedEvery: time.Minute, GraceWindow: 30 * time.Second,
		CreatedAt: t0,
	}
	if err := m.UpsertPingMonitor(ctx, mon); err != nil {
		t.Fatal(err)
	}
	// 3 events: one before the window, two within. ASC order expected.
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "mon1", Timestamp: t0.Add(-2 * time.Hour), Status: "ok", DurationMS: 999})
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "mon1", Timestamp: t0.Add(-30 * time.Minute), Status: "ok", DurationMS: 100})
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "mon1", Timestamp: t0.Add(-10 * time.Minute), Status: "fail", DurationMS: 200})

	out, err := s.ListPingEventsSince(ctx, "o1", "mon1", t0.Add(-1*time.Hour))
	if err != nil {
		t.Fatalf("ListPingEventsSince: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 events in window, got %d: %+v", len(out), out)
	}
	if out[0].DurationMS != 100 || out[1].DurationMS != 200 {
		t.Fatalf("wrong order or values: %+v", out)
	}
	if out[0].Timestamp.After(out[1].Timestamp) {
		t.Fatalf("expected ASC by ts, got %v then %v", out[0].Timestamp, out[1].Timestamp)
	}
}

func TestListLatePings(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewEventStore(db)
	t0 := time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC)

	fresh := &domain.PingMonitor{ID: "fresh", OrgID: "o1", ProjectID: "p1", Name: "fresh", Kind: "cron", Token: "tf", ExpectedEvery: 60 * time.Second, GraceWindow: 30 * time.Second, CreatedAt: t0}
	late := &domain.PingMonitor{ID: "late", OrgID: "o1", ProjectID: "p1", Name: "late", Kind: "cron", Token: "tl", ExpectedEvery: 60 * time.Second, GraceWindow: 30 * time.Second, CreatedAt: t0}
	_ = m.UpsertPingMonitor(ctx, fresh)
	_ = m.UpsertPingMonitor(ctx, late)
	now := t0.Add(5 * time.Minute)
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "fresh", Timestamp: now.Add(-30 * time.Second)})
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "late", Timestamp: now.Add(-3 * time.Minute)})

	out, err := s.ListLatePings(ctx, "o1", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].ID != "late" {
		t.Fatalf("expected only 'late': %+v", out)
	}
}

// TestPingQueriesAreOrgScoped is the regression guard for the ping reads that
// keyed on monitor_id alone. Monitor ids are opaque strings supplied by the
// caller, so "the caller looked it up in the right org first" was the only
// thing standing between org B and org A's probe history.
func TestPingQueriesAreOrgScoped(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewEventStore(db)
	t0 := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)

	// Two orgs, one monitor id each. Colliding ids are not required for the
	// leak — asking for A's id while scoped to B must simply return nothing.
	for _, o := range []struct{ org, mon, tok string }{{"o_a", "mon_a", "ta"}, {"o_b", "mon_b", "tb"}} {
		if err := m.UpsertPingMonitor(ctx, &domain.PingMonitor{
			ID: domain.PingMonitorID(o.mon), OrgID: domain.OrgID(o.org), ProjectID: "p1",
			Name: o.mon, Kind: "cron", Token: o.tok,
			ExpectedEvery: time.Minute, GraceWindow: 30 * time.Second, CreatedAt: t0,
		}); err != nil {
			t.Fatalf("UpsertPingMonitor %s: %v", o.mon, err)
		}
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: domain.OrgID(o.org), MonitorID: domain.PingMonitorID(o.mon),
			Timestamp: t0.Add(-10 * time.Minute), Status: "ok", DurationMS: 42,
		}); err != nil {
			t.Fatalf("RecordPing %s: %v", o.mon, err)
		}
	}

	if _, err := s.LastPing(ctx, "o_b", "mon_a"); err == nil {
		t.Error("LastPing returned org A's monitor to org B")
	}
	if got, _ := s.ListPingEventsSince(ctx, "o_b", "mon_a", t0.Add(-time.Hour)); len(got) != 0 {
		t.Errorf("ListPingEventsSince leaked %d of org A's events to org B", len(got))
	}
	late, err := s.ListLatePings(ctx, "o_b", t0)
	if err != nil {
		t.Fatalf("ListLatePings: %v", err)
	}
	for _, mon := range late {
		if mon.OrgID != "o_b" {
			t.Errorf("ListLatePings returned monitor %s from org %s to org o_b", mon.ID, mon.OrgID)
		}
	}

	// And the happy path still works within the right org.
	if _, err := s.LastPing(ctx, "o_a", "mon_a"); err != nil {
		t.Errorf("LastPing failed inside the owning org: %v", err)
	}
}

func TestRecentPingsNewestFirstAndCapped(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	t0 := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	for i, status := range []string{"ok", "fail", "fail", "fail"} {
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: "o1", MonitorID: "mon1",
			Timestamp: t0.Add(time.Duration(i) * time.Minute), Status: status,
		}); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}
	// Another monitor's failures must never leak into this window.
	_ = s.RecordPing(ctx, &domain.PingEvent{OrgID: "o1", MonitorID: "mon2", Timestamp: t0, Status: "fail"})

	got, err := s.RecentPings(ctx, "o1", "mon1", 3)
	if err != nil {
		t.Fatalf("RecentPings: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d pings, want 3", len(got))
	}
	if !got[0].Timestamp.Equal(t0.Add(3 * time.Minute)) {
		t.Errorf("got[0] = %v, want newest first (%v)", got[0].Timestamp, t0.Add(3*time.Minute))
	}
	for i, p := range got {
		if p.Status != "fail" {
			t.Errorf("got[%d].Status = %q, want fail", i, p.Status)
		}
	}

	// A monitor with fewer results than asked for returns what it has, so the
	// caller can tell "not enough evidence" from "three failures".
	short, err := s.RecentPings(ctx, "o1", "mon2", 3)
	if err != nil || len(short) != 1 {
		t.Fatalf("RecentPings(mon2) = %d rows, %v; want 1 row", len(short), err)
	}
}
