// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestPingMonitorCRUD(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	mon := &domain.PingMonitor{
		ID: "mon_1", OrgID: "o1", ProjectID: "p1",
		Name: "nightly-export", Kind: "cron", Token: "t-secret",
		ExpectedEvery: time.Hour, GraceWindow: 5 * time.Minute,
		CreatedAt: time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC),
	}
	if err := m.UpsertPingMonitor(ctx, mon); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, err := m.GetPingMonitor(ctx, "o1", "mon_1")
	if err != nil || got == nil {
		t.Fatalf("get: %v got=%v", err, got)
	}
	if got.Name != "nightly-export" || got.ExpectedEvery != time.Hour {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	byTok, err := m.LookupPingMonitorByToken(ctx, "t-secret")
	if err != nil || byTok == nil || byTok.ID != "mon_1" {
		t.Fatalf("lookup-by-token: %v %+v", err, byTok)
	}
	list, err := m.ListPingMonitors(ctx, "o1")
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v len=%d", err, len(list))
	}
	if err := m.DeletePingMonitor(ctx, "o1", "mon_1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	list, _ = m.ListPingMonitors(ctx, "o1")
	if len(list) != 0 {
		t.Fatalf("expected empty after delete, got %d", len(list))
	}
}

// TestPingMonitor_ConfigRoundTrip covers the two columns Task 6 adds: a
// monitor's kind-specific Config map (JSON) and a ping event's Detail string.
func TestPingMonitor_ConfigRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewEventStore(db)

	mon := &domain.PingMonitor{ID: "m_cfg", OrgID: "o1", ProjectID: "p1", Name: "db", Kind: "tcp",
		Config: map[string]string{"host": "db.internal:5432"}}
	if err := m.UpsertPingMonitor(ctx, mon); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetPingMonitor(ctx, "o1", "m_cfg")
	if err != nil || got.Config["host"] != "db.internal:5432" {
		t.Fatalf("got %+v, %v", got, err)
	}
	ev := &domain.PingEvent{OrgID: "o1", MonitorID: "m_cfg", Timestamp: time.Now().UTC(), Status: "fail", Detail: "connection refused"}
	if err := s.RecordPing(ctx, ev); err != nil {
		t.Fatal(err)
	}
	evs, _ := s.ListPingEventsSince(ctx, "o1", "m_cfg", time.Now().Add(-time.Hour))
	if len(evs) != 1 || evs[0].Detail != "connection refused" {
		t.Fatalf("events = %+v", evs)
	}
}

// TestListActiveMonitors_IncludesEveryActiveKind is the regression test for
// the critical bug the final review found: ListActiveMonitors (formerly
// ListUptimeMonitors) filtered "kind = 'uptime'", so a tcp or dns monitor
// never reached UptimeDown/TLSExpiring and a failing one never opened an
// alert. It must list every kind but cron.
func TestListActiveMonitors_IncludesEveryActiveKind(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	for _, mon := range []domain.PingMonitor{
		{ID: "m_http", OrgID: "o1", ProjectID: "p1", Name: "web", Kind: "uptime", Token: "t_http", URL: "https://x.example.com"},
		{ID: "m_tcp", OrgID: "o1", ProjectID: "p1", Name: "db", Kind: "tcp", Token: "t_tcp", Config: map[string]string{"host": "db.internal:5432"}},
		{ID: "m_dns", OrgID: "o1", ProjectID: "p1", Name: "apex", Kind: "dns", Token: "t_dns", Config: map[string]string{"record": "example.org"}},
		{ID: "m_cron", OrgID: "o1", ProjectID: "p1", Name: "nightly", Kind: "cron", Token: "t_cron"},
	} {
		if err := m.UpsertPingMonitor(ctx, &mon); err != nil {
			t.Fatalf("upsert %s: %v", mon.ID, err)
		}
	}

	list, err := m.ListActiveMonitors(ctx, "o1")
	if err != nil {
		t.Fatalf("ListActiveMonitors: %v", err)
	}
	got := map[domain.PingMonitorID]bool{}
	for _, p := range list {
		got[p.ID] = true
	}
	for _, want := range []domain.PingMonitorID{"m_http", "m_tcp", "m_dns"} {
		if !got[want] {
			t.Errorf("ListActiveMonitors missing %s: %+v", want, list)
		}
	}
	if got["m_cron"] {
		t.Errorf("ListActiveMonitors must not list the cron monitor: %+v", list)
	}
}

func TestListSnoozedProjects(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	for _, id := range []domain.OrgID{"o1", "o2"} {
		if err := m.CreateOrg(ctx, &domain.Org{ID: id, Name: string(id), Plan: "self_hosted", CreatedAt: now}); err != nil {
			t.Fatalf("CreateOrg %s: %v", id, err)
		}
	}
	for _, p := range []struct {
		id, org string
		snooze  *time.Time
	}{
		{"p_active", "o1", ptrTime(now.Add(10 * time.Minute))},
		{"p_expired", "o1", ptrTime(now.Add(-time.Minute))},
		{"p_never", "o1", nil},
		{"p_other_org", "o2", ptrTime(now.Add(10 * time.Minute))},
	} {
		if err := m.CreateProject(ctx, &domain.Project{
			ID: domain.ProjectID(p.id), OrgID: domain.OrgID(p.org), Name: p.id,
			Slug: p.id, CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject %s: %v", p.id, err)
		}
		if p.snooze != nil {
			if err := m.SnoozeProject(ctx, domain.OrgID(p.org), domain.ProjectID(p.id), *p.snooze); err != nil {
				t.Fatalf("SnoozeProject %s: %v", p.id, err)
			}
		}
	}

	got, err := m.ListSnoozedProjects(ctx, "o1", now)
	if err != nil {
		t.Fatalf("ListSnoozedProjects: %v", err)
	}
	if len(got) != 1 || got[0] != "p_active" {
		t.Fatalf("got %v, want [p_active] — expired snoozes and other orgs must not appear", got)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }
