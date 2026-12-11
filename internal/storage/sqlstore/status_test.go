// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// fixture seeds an org+project+monitor of the requested kind, then returns
// the IDs needed by the assertions.
func seedStatusFixture(t *testing.T, ctx context.Context, m *MetaStore, kind string, monitorCreatedAt time.Time) (domain.OrgID, domain.ProjectID, domain.PingMonitorID) {
	t.Helper()
	org := &domain.Org{ID: "o1", Name: "Acme", Plan: "self_hosted", CreatedAt: monitorCreatedAt}
	if err := m.CreateOrg(ctx, org); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	proj := &domain.Project{ID: "p1", OrgID: "o1", Slug: "site", Name: "Site", CreatedAt: monitorCreatedAt}
	if err := m.CreateProject(ctx, proj); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	mon := &domain.PingMonitor{
		ID: "mon1", OrgID: "o1", ProjectID: "p1", Name: "monitor", Kind: kind, Token: "tok",
		ExpectedEvery: 60 * time.Second, GraceWindow: 30 * time.Second,
		URL: "https://example.com/", Method: "GET", ExpectedStatus: 200, TimeoutSeconds: 10,
		CreatedAt: monitorCreatedAt,
	}
	if err := m.UpsertPingMonitor(ctx, mon); err != nil {
		t.Fatalf("UpsertPingMonitor: %v", err)
	}
	return "o1", "p1", "mon1"
}

func TestStatusPageCRUD(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "uptime", now)

	page := &domain.StatusPage{
		ID: "sp_1", OrgID: orgID, ProjectID: projectID,
		Slug: "acme-site", Name: "Acme Site", Description: "Public status",
		PublicEnabled: true, BrandColor: "#0f172a",
		PublicToken: "1111111111111111111111111111111111111111",
	}
	if err := s.CreateStatusPage(ctx, page); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}

	got, err := s.GetStatusPageByPublicToken(ctx, page.PublicToken)
	if err != nil || got == nil {
		t.Fatalf("GetStatusPageByPublicToken: %v got=%v", err, got)
	}
	if !got.PublicEnabled || got.Name != "Acme Site" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	got.Name = "Acme Site v2"
	got.BrandLogoURL = "https://acme.example/logo.svg"
	if err := s.UpdateStatusPage(ctx, got); err != nil {
		t.Fatalf("UpdateStatusPage: %v", err)
	}
	got, _ = s.GetStatusPage(ctx, orgID, "sp_1")
	if got.Name != "Acme Site v2" || got.BrandLogoURL == "" {
		t.Fatalf("update lost: %+v", got)
	}

	byProj, _ := s.GetStatusPageByProject(ctx, orgID, projectID)
	if byProj == nil || byProj.ID != "sp_1" {
		t.Fatalf("GetStatusPageByProject: %+v", byProj)
	}
}

func TestStatusComponentCRUDAndMonitorUnlink(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	orgID, projectID, monID := seedStatusFixture(t, ctx, m, "uptime", now)

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)

	// Three components: one wired, one manual-only, one wired then deleted.
	c1 := &domain.StatusComponent{ID: "c1", OrgID: "o1", StatusPageID: "sp", Name: "Web", MonitorID: monID, Position: 0}
	c2 := &domain.StatusComponent{ID: "c2", OrgID: "o1", StatusPageID: "sp", Name: "Manual", Position: 1, StatusMode: domain.StatusModeManual, CurrentStatus: domain.StatusDegraded}
	c3 := &domain.StatusComponent{ID: "c3", OrgID: "o1", StatusPageID: "sp", Name: "Throwaway", MonitorID: monID, Position: 2}
	for _, c := range []*domain.StatusComponent{c1, c2, c3} {
		if err := s.CreateComponent(ctx, c); err != nil {
			t.Fatalf("CreateComponent %s: %v", c.ID, err)
		}
	}

	count, err := s.CountComponentsForMonitor(ctx, "o1", monID)
	if err != nil || count != 2 {
		t.Fatalf("CountComponentsForMonitor: count=%d err=%v", count, err)
	}

	list, _ := s.ListComponents(ctx, "o1", "sp")
	if len(list) != 3 {
		t.Fatalf("ListComponents: %d", len(list))
	}
	// Should be ordered by position.
	if list[0].ID != "c1" || list[1].ID != "c2" || list[2].ID != "c3" {
		t.Fatalf("ordering wrong: %+v", list)
	}

	// Manual-mode component returns its set status verbatim.
	if list[1].CurrentStatus != domain.StatusDegraded || list[1].StatusMode != domain.StatusModeManual {
		t.Fatalf("manual c2 mismatch: %+v", list[1])
	}

	// Delete the wired monitor → c1 and c3 should have monitor_id NULLed.
	if err := m.DeletePingMonitor(ctx, orgID, monID); err != nil {
		t.Fatalf("DeletePingMonitor: %v", err)
	}
	after, _ := s.ListComponents(ctx, "o1", "sp")
	for _, c := range after {
		if c.ID == "c1" || c.ID == "c3" {
			if c.MonitorID != "" {
				t.Fatalf("expected NULL monitor on %s after delete, got %q", c.ID, c.MonitorID)
			}
		}
	}
	// And the count of wired components for that monitor goes to zero.
	count, _ = s.CountComponentsForMonitor(ctx, "o1", monID)
	if count != 0 {
		t.Fatalf("expected 0 wired after delete, got %d", count)
	}

	// Deleting a component honours pageID scoping.
	if err := s.DeleteComponent(ctx, "o1", "sp", "c3"); err != nil {
		t.Fatalf("DeleteComponent: %v", err)
	}
	final, _ := s.ListComponents(ctx, "o1", "sp")
	if len(final) != 2 {
		t.Fatalf("post-delete count: %d", len(final))
	}
}

func TestUptimeLiveSignal(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	orgID, projectID, monID := seedStatusFixture(t, ctx, m, "uptime", now.Add(-time.Hour))

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)
	c := &domain.StatusComponent{ID: "c", OrgID: "o1", StatusPageID: "sp", Name: "Web", MonitorID: monID}
	_ = s.CreateComponent(ctx, c)

	// no events → operational with HasData=false
	sig, err := s.LiveSignalForComponent(ctx, c, now)
	if err != nil {
		t.Fatalf("LiveSignalForComponent: %v", err)
	}
	if sig.Status != domain.StatusOperational || sig.HasData {
		t.Fatalf("no-data: %+v", sig)
	}

	// 5 ok pings → operational with data
	for i := 0; i < 5; i++ {
		_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: now.Add(time.Duration(-i) * time.Minute), Status: "ok"})
	}
	sig, _ = s.LiveSignalForComponent(ctx, c, now)
	if sig.Status != domain.StatusOperational || !sig.HasData {
		t.Fatalf("all-ok: %+v", sig)
	}

	// Newer fail → mixed = degraded
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: now.Add(time.Second), Status: "fail"})
	sig, _ = s.LiveSignalForComponent(ctx, c, now.Add(2*time.Second))
	if sig.Status != domain.StatusDegraded {
		t.Fatalf("mixed: %+v", sig)
	}

	// Drown the oks with fails so that the last 5 are all fail → major_outage
	for i := 0; i < 5; i++ {
		_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: now.Add(time.Duration(i+10) * time.Second), Status: "fail"})
	}
	sig, _ = s.LiveSignalForComponent(ctx, c, now.Add(time.Minute))
	if sig.Status != domain.StatusMajorOutage {
		t.Fatalf("all-fail: %+v", sig)
	}

	// Manual-only component (no monitor) → unknown.
	mc := &domain.StatusComponent{ID: "mc", OrgID: "o1", StatusPageID: "sp", Name: "Manual"}
	_ = s.CreateComponent(ctx, mc)
	sig, _ = s.LiveSignalForComponent(ctx, mc, now)
	if sig.Status != "unknown" || sig.HasData {
		t.Fatalf("manual-only live: %+v", sig)
	}
}

func TestCronLiveSignal(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	es := NewEventStore(db)
	t0 := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	// expected_every=60s, grace=30s — same as the seedStatusFixture default.
	orgID, projectID, monID := seedStatusFixture(t, ctx, m, "cron", t0)

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)
	c := &domain.StatusComponent{ID: "c", OrgID: "o1", StatusPageID: "sp", Name: "Cron", MonitorID: monID}
	_ = s.CreateComponent(ctx, c)

	// Recently created, no pings, asOf within expected+grace window of created_at → operational.
	sig, err := s.LiveSignalForComponent(ctx, c, t0.Add(45*time.Second))
	if err != nil {
		t.Fatalf("LiveSignalForComponent: %v", err)
	}
	if sig.Status != domain.StatusOperational {
		t.Fatalf("fresh-no-pings: %+v", sig)
	}

	// A ping at t0+30s. Now look at t0+1m: 30s since last ping, well under expected+grace=90s.
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: t0.Add(30 * time.Second), Status: "ok"})
	sig, _ = s.LiveSignalForComponent(ctx, c, t0.Add(60*time.Second))
	if sig.Status != domain.StatusOperational || !sig.HasData {
		t.Fatalf("ontime: %+v", sig)
	}

	// 2m after last ping → 30s overdue past expected+grace=90s → degraded.
	sig, _ = s.LiveSignalForComponent(ctx, c, t0.Add(2*time.Minute+30*time.Second))
	if sig.Status != domain.StatusDegraded {
		t.Fatalf("slightly-overdue (got %s): %+v", sig.Status, sig)
	}

	// Way overdue → major_outage.
	sig, _ = s.LiveSignalForComponent(ctx, c, t0.Add(10*time.Minute))
	if sig.Status != domain.StatusMajorOutage {
		t.Fatalf("very-overdue: %+v", sig)
	}
}

func TestHistoryForUptimeComponent(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	orgID, projectID, monID := seedStatusFixture(t, ctx, m, "uptime", now.AddDate(0, 0, -100))

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)
	c := &domain.StatusComponent{ID: "c", OrgID: "o1", StatusPageID: "sp", Name: "Web", MonitorID: monID}
	_ = s.CreateComponent(ctx, c)
	mon, _ := m.GetPingMonitor(ctx, orgID, monID)

	// Day -1: all ok. Day -2: mixed. Day -3: all fail. Day -4: nothing.
	day := func(offset int, hour int, min int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()+offset, hour, min, 0, 0, time.UTC)
	}
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: day(-1, 8, 0), Status: "ok"})
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: day(-1, 14, 0), Status: "ok"})
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: day(-2, 8, 0), Status: "ok"})
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: day(-2, 14, 0), Status: "fail"})
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: day(-3, 8, 0), Status: "fail"})

	cells, err := s.HistoryForComponent(ctx, c, mon, now)
	if err != nil {
		t.Fatalf("HistoryForComponent: %v", err)
	}
	if len(cells) != 90 {
		t.Fatalf("expected 90 cells, got %d", len(cells))
	}
	statusByOffset := func(offset int) string {
		for _, cell := range cells {
			if cell.Bucket.Year() == day(offset, 0, 0).Year() && cell.Bucket.YearDay() == day(offset, 0, 0).YearDay() {
				return cell.Status
			}
		}
		return "missing"
	}
	if got := statusByOffset(-1); got != "ok" {
		t.Errorf("day -1 (all ok): got %s", got)
	}
	if got := statusByOffset(-2); got != "mixed" {
		t.Errorf("day -2 (mixed): got %s", got)
	}
	if got := statusByOffset(-3); got != "fail" {
		t.Errorf("day -3 (all fail): got %s", got)
	}
	if got := statusByOffset(-4); got != "no_data" {
		t.Errorf("day -4 (no data, uptime): got %s", got)
	}
}

func TestHistoryForCronComponent(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	orgID, projectID, monID := seedStatusFixture(t, ctx, m, "cron", now.AddDate(0, 0, -10))

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)
	c := &domain.StatusComponent{ID: "c", OrgID: "o1", StatusPageID: "sp", Name: "Cron", MonitorID: monID}
	_ = s.CreateComponent(ctx, c)
	mon, _ := m.GetPingMonitor(ctx, orgID, monID)

	day := func(offset int, hour int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()+offset, hour, 0, 0, 0, time.UTC)
	}
	// Day -1: a ping. Day -2: nothing (missed). Day -100: before monitor existed (unknown).
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID, Timestamp: day(-1, 8), Status: "ok"})

	cells, err := s.HistoryForComponent(ctx, c, mon, now)
	if err != nil {
		t.Fatalf("HistoryForComponent: %v", err)
	}
	statusByOffset := func(offset int) string {
		for _, cell := range cells {
			if cell.Bucket.Year() == day(offset, 0).Year() && cell.Bucket.YearDay() == day(offset, 0).YearDay() {
				return cell.Status
			}
		}
		return "missing"
	}
	if got := statusByOffset(-1); got != "ok" {
		t.Errorf("day -1 (cron ping): got %s", got)
	}
	if got := statusByOffset(-2); got != "fail" {
		t.Errorf("day -2 (cron silence): got %s", got)
	}
	// Day -50 is before the monitor existed (created at -10). Should be no_data.
	if got := statusByOffset(-50); got != "no_data" {
		t.Errorf("day -50 (before monitor): got %s", got)
	}
}

func TestHistoryForManualOnlyComponent(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "uptime", now)

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)
	c := &domain.StatusComponent{ID: "c", OrgID: "o1", StatusPageID: "sp", Name: "Manual"}
	_ = s.CreateComponent(ctx, c)

	cells, err := s.HistoryForComponent(ctx, c, nil, now)
	if err != nil {
		t.Fatalf("HistoryForComponent (manual): %v", err)
	}
	if cells != nil {
		t.Fatalf("expected nil for manual-only, got %d cells", len(cells))
	}
}

// TestStatusComponentsAreOrgScoped guards the status_* child tables. They
// carried no org_id at all until migration 0035 — the org was reachable only
// by joining back through status_page_id — so every tenant check lived in the
// handler and Postgres RLS could not express one.
func TestStatusComponentsAreOrgScoped(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)

	for _, o := range []domain.OrgID{"o_a", "o_b"} {
		if err := m.CreateOrg(ctx, &domain.Org{ID: o, Name: string(o), Plan: "self_hosted", CreatedAt: now}); err != nil {
			t.Fatalf("CreateOrg %s: %v", o, err)
		}
	}
	if err := m.CreateProject(ctx, &domain.Project{ID: "p_a", OrgID: "o_a", Slug: "web", Name: "web", CreatedAt: now}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := s.CreateStatusPage(ctx, &domain.StatusPage{
		ID: "sp_a", OrgID: "o_a", ProjectID: "p_a", Slug: "acme", Name: "Acme",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}
	// status_components.monitor_id is an FK, so the monitor has to exist.
	if err := m.UpsertPingMonitor(ctx, &domain.PingMonitor{
		ID: "mon_a", OrgID: "o_a", ProjectID: "p_a", Name: "api", Kind: "uptime",
		Token: "montok_a", ExpectedEvery: time.Minute, GraceWindow: 30 * time.Second,
		URL: "https://example.com", CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertPingMonitor: %v", err)
	}
	if err := s.CreateComponent(ctx, &domain.StatusComponent{
		ID: "sc_a", OrgID: "o_a", StatusPageID: "sp_a", Name: "API", MonitorID: "mon_a",
	}); err != nil {
		t.Fatalf("CreateComponent: %v", err)
	}

	if got, err := s.ListComponents(ctx, "o_b", "sp_a"); err != nil || len(got) != 0 {
		t.Errorf("ListComponents leaked %d of org A's components to org B (err=%v)", len(got), err)
	}
	if _, err := s.GetComponent(ctx, "o_b", "sp_a", "sc_a"); err == nil {
		t.Error("GetComponent returned org A's component to org B")
	}
	if n, err := s.CountComponentsForMonitor(ctx, "o_b", "mon_a"); err != nil || n != 0 {
		t.Errorf("CountComponentsForMonitor counted %d of org A's components for org B (err=%v)", n, err)
	}
	if err := s.DeleteComponent(ctx, "o_b", "sp_a", "sc_a"); err != nil {
		t.Fatalf("DeleteComponent as org B: %v", err)
	}
	if got, err := s.ListComponents(ctx, "o_a", "sp_a"); err != nil || len(got) != 1 {
		t.Errorf("org B deleted org A's component: owner now sees %d (err=%v), want 1", len(got), err)
	}
}

// TestStatusPagePublicToken covers the capability-URL half of the public page:
// the token is what resolves it, and the slug no longer has to be unique across
// the install.
//
// Before this, the public URL was /status/{slug} and slug defaulted to the
// project's own — "web", "api", "shop" — so every status page on an install was
// reachable by guessing short common words. The token is the authorisation now;
// the slug is decoration on the front of it.
func TestStatusPagePublicToken(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "uptime", now)

	page := &domain.StatusPage{
		ID: "sp_1", OrgID: orgID, ProjectID: projectID,
		Slug: "acme", Name: "Acme Status", PublicEnabled: true,
		PublicToken: "0123456789abcdef0123456789abcdef01234567",
		CreatedAt:   now, UpdatedAt: now,
	}
	if err := s.CreateStatusPage(ctx, page); err != nil {
		t.Fatalf("CreateStatusPage: %v", err)
	}

	got, err := s.GetStatusPageByPublicToken(ctx, page.PublicToken)
	if err != nil {
		t.Fatalf("GetStatusPageByPublicToken: %v", err)
	}
	if got.ID != page.ID {
		t.Errorf("resolved %q, want %q", got.ID, page.ID)
	}
	if got.PublicToken != page.PublicToken {
		t.Errorf("token round-tripped as %q", got.PublicToken)
	}
	if got.Slug != "acme" {
		t.Errorf("slug round-tripped as %q", got.Slug)
	}

	// An unknown token is not found, not an error and not somebody else's page.
	if _, err := s.GetStatusPageByPublicToken(ctx, "ffffffffffffffffffffffffffffffffffffffff"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown token: err = %v, want ErrNotFound", err)
	}
}

// TestStatusPageSlugIsUniquePerOrgNotPerInstall is the other half of the
// change, and it removes a cross-tenant read.
//
// The unique index on slug used to be global, which is why uniqueSlug probed it
// with GetStatusPageBySlug on the privileged pool: one org could test whether
// another org had taken a name. With the token carrying the identity, the slug
// only has to be unique inside its own org.
func TestStatusPageSlugIsUniquePerOrgNotPerInstall(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)

	for _, org := range []domain.OrgID{"o_a", "o_b"} {
		if err := m.CreateOrg(ctx, &domain.Org{
			ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrg %s: %v", org, err)
		}
		if err := m.CreateProject(ctx, &domain.Project{
			ID: domain.ProjectID("p_" + string(org)), OrgID: org,
			Slug: "site", Name: "Site", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject %s: %v", org, err)
		}
	}

	// Both orgs want to be called "status". They may.
	for i, org := range []domain.OrgID{"o_a", "o_b"} {
		if err := s.CreateStatusPage(ctx, &domain.StatusPage{
			ID:          domain.StatusPageID(fmt.Sprintf("sp_%d", i)),
			OrgID:       org,
			ProjectID:   domain.ProjectID("p_" + string(org)),
			Slug:        "status",
			Name:        "Status",
			PublicToken: fmt.Sprintf("%040d", i),
			CreatedAt:   now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateStatusPage for %s: %v — the slug index is still global", org, err)
		}
	}

	// Within one org it is still a collision.
	err := s.CreateStatusPage(ctx, &domain.StatusPage{
		ID: "sp_dup", OrgID: "o_a", ProjectID: "p_o_a", Slug: "status", Name: "Dup",
		PublicToken: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CreatedAt:   now, UpdatedAt: now,
	})
	if err == nil {
		t.Error("two status pages in one org took the same slug")
	}
}

// TestMigration0039BackfillGivesExistingPagesATokfen is the one path the rest of
// this file cannot reach.
//
// Every test above creates its pages through the store, which mints a token in
// Go. Pages that already existed when 0039 ran get theirs from a SQL expression
// instead — and that expression is the only part of the migration with no
// portable spelling, so it is written twice and tested nowhere. It is also the
// part that will actually run on the existing installs.
//
// So: read the statement out of the shipped migration and run it for real,
// against rows whose token has been cleared to look pre-migration.
func TestMigration0039BackfillGivesExistingPagesAToken(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)

	for i, org := range []domain.OrgID{"o_a", "o_b"} {
		if err := m.CreateOrg(ctx, &domain.Org{ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now}); err != nil {
			t.Fatalf("CreateOrg: %v", err)
		}
		if err := m.CreateProject(ctx, &domain.Project{
			ID: domain.ProjectID("p_" + string(org)), OrgID: org, Slug: "site", Name: "Site", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject: %v", err)
		}
		if err := s.CreateStatusPage(ctx, &domain.StatusPage{
			ID: domain.StatusPageID(fmt.Sprintf("sp_%d", i)), OrgID: org,
			ProjectID: domain.ProjectID("p_" + string(org)), Slug: "status", Name: "Status",
			PublicToken: fmt.Sprintf("%040d", i+1), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateStatusPage: %v", err)
		}
	}

	// Make them look like rows written before the column existed. The unique
	// index has to go first — two empty strings collide.
	raw := db.Raw()
	if _, err := raw.ExecContext(ctx, `DROP INDEX idx_status_pages_public_token`); err != nil {
		t.Fatalf("drop index: %v", err)
	}
	if _, err := raw.ExecContext(ctx, `UPDATE status_pages SET public_token = ''`); err != nil {
		t.Fatalf("clear tokens: %v", err)
	}

	if _, err := raw.ExecContext(ctx, backfillStatementFrom(t, "migrations/0039_status_page_public_token.sql")); err != nil {
		t.Fatalf("run the shipped backfill: %v", err)
	}

	rows, err := raw.QueryContext(ctx, `SELECT id, public_token FROM status_pages ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	var n int
	for rows.Next() {
		var id, token string
		if err := rows.Scan(&id, &token); err != nil {
			t.Fatal(err)
		}
		n++
		if len(token) != 2*domain.PublicTokenBytes {
			t.Errorf("%s: token %q is %d characters, want %d",
				id, token, len(token), 2*domain.PublicTokenBytes)
		}
		if strings.Trim(token, "0123456789abcdef") != "" {
			t.Errorf("%s: token %q is not lowercase hex", id, token)
		}
		if seen[token] {
			t.Errorf("%s: token %q was handed to more than one page — the expression "+
				"is being evaluated once for the whole statement, not per row", id, token)
		}
		seen[token] = true
	}
	if n != 2 {
		t.Fatalf("checked %d pages, want 2", n)
	}
}

// backfillStatementFrom pulls the UPDATE out of a migration file so the test
// runs the SQL that actually ships, rather than a copy that can drift from it.
func backfillStatementFrom(t *testing.T, path string) string {
	t.Helper()
	body, err := fs.ReadFile(migrationsFS, path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	i := strings.Index(string(body), "UPDATE status_pages")
	if i < 0 {
		t.Fatalf("%s has no UPDATE statement — has the backfill been renamed?", path)
	}
	stmt := string(body)[i:]
	j := strings.Index(stmt, ";")
	if j < 0 {
		t.Fatalf("%s: unterminated UPDATE", path)
	}
	return stmt[:j+1]
}

// The 90-day bar must outlive raw ping_events. Before the rollup it was built
// straight from ping_events, which retention deletes after PingsDays (14), so
// 76 of the 90 cells on every public status page were permanently grey.
func TestHistoryForComponentSurvivesPingPrune(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	s := NewStatusStore(db)
	es := NewEventStore(db)
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	orgID, projectID, monID := seedStatusFixture(t, ctx, m, "uptime", now.AddDate(0, 0, -90))

	page := &domain.StatusPage{ID: "sp", OrgID: orgID, ProjectID: projectID, Slug: "x", Name: "X"}
	_ = s.CreateStatusPage(ctx, page)
	c := &domain.StatusComponent{ID: "c", OrgID: orgID, StatusPageID: "sp", Name: "API", MonitorID: monID}
	_ = s.CreateComponent(ctx, c)
	mon, _ := m.GetPingMonitor(ctx, orgID, monID)

	// 60 days ago: nine good probes and one bad one. Well past PingsDays.
	old := now.AddDate(0, 0, -60)
	for i := 0; i < 9; i++ {
		_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID,
			Timestamp: old.Add(time.Duration(i) * time.Minute), Status: "ok", DurationMS: 120})
	}
	_ = es.RecordPing(ctx, &domain.PingEvent{OrgID: orgID, MonitorID: monID,
		Timestamp: old.Add(9 * time.Minute), Status: "fail", DurationMS: 10000})

	if _, err := es.Prune(ctx, domain.RetentionPolicy{OrgID: orgID, PingsDays: 14, PingRollupDays: 400}, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	cells, err := s.HistoryForComponent(ctx, c, mon, now)
	if err != nil {
		t.Fatalf("HistoryForComponent: %v", err)
	}
	var cell domain.HistoryCell
	for _, got := range cells {
		if got.Bucket.YearDay() == old.YearDay() && got.Bucket.Year() == old.Year() {
			cell = got
		}
	}
	if cell.Status != "mixed" || cell.OKs != 9 || cell.Fails != 1 {
		t.Errorf("day -60 after prune = %+v, want mixed 9/1 from the rollup", cell)
	}
	// The cell carries that day's window, so the page can show a percentage and
	// a p95 without a second query per day.
	if pct := cell.Window.UptimePct(); pct != 90 {
		t.Errorf("day -60 UptimePct() = %v, want 90", pct)
	}
	if p95 := cell.Window.Percentile(0.95); p95 != 250 {
		t.Errorf("day -60 p95 = %d, want 250 (120ms probes; the 10s failure is excluded)", p95)
	}
}
