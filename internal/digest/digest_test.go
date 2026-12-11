// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package digest

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// --- Fakes (no embedding — explicit methods so the test reads like a spec) ---

type fakeMeta struct {
	project *domain.Project
	mons    []domain.PingMonitor
	hosts   []domain.Host
}

func (f *fakeMeta) GetProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID) (*domain.Project, error) {
	return f.project, nil
}
func (f *fakeMeta) ListPingMonitorsForProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.PingMonitor, error) {
	return f.mons, nil
}
func (f *fakeMeta) ListHosts(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.Host, error) {
	return f.hosts, nil
}

type fakeEvents struct {
	pings  map[domain.PingMonitorID]*domain.PingEvent
	vitals []domain.HostVitalsLatest
}

func (f *fakeEvents) LastPing(_ context.Context, _ domain.OrgID, id domain.PingMonitorID) (*domain.PingEvent, error) {
	return f.pings[id], nil
}
func (f *fakeEvents) ListLatestVitals(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.HostVitalsLatest, error) {
	return f.vitals, nil
}

type fakeErrors struct {
	groups   []domain.ErrorGroup
	prior    map[string]time.Time
	releases []domain.ProjectRelease
}

func (f *fakeErrors) IngestError(context.Context, *domain.ErrorEvent) error {
	return nil
}
func (f *fakeErrors) GetErrorGroup(context.Context, domain.OrgID, domain.ProjectID, string) (*domain.ErrorGroup, error) {
	return nil, nil
}
func (f *fakeErrors) GetGroupByKey(context.Context, domain.OrgID, string, []domain.ProjectID) (*domain.ErrorGroup, error) {
	return nil, domain.ErrNotFound
}
func (f *fakeErrors) ListErrorGroups(context.Context, domain.ErrorGroupQuery) ([]domain.ErrorGroup, error) {
	return f.groups, nil
}
func (f *fakeErrors) ListErrorEvents(context.Context, domain.ErrorEventQuery) ([]domain.ErrorEvent, error) {
	return nil, nil
}
func (f *fakeErrors) CountErrorsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error) {
	return 0, nil
}
func (f *fakeErrors) CountErrorsInWindowByPlatform(context.Context, domain.OrgID, domain.ProjectID, string, time.Time, time.Time) (int64, error) {
	return 0, nil
}
func (f *fakeErrors) UpdateGroupStatus(context.Context, domain.OrgID, domain.ProjectID, string, string) error {
	return nil
}
func (f *fakeErrors) LastEventBeforePerGroup(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ []string, _ time.Time) (map[string]time.Time, error) {
	return f.prior, nil
}
func (f *fakeErrors) ListProjectReleases(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ time.Time, _ int) ([]domain.ProjectRelease, error) {
	return f.releases, nil
}
func (f *fakeErrors) SetGroupAssignee(context.Context, domain.OrgID, domain.ProjectID, string, *domain.UserID) error {
	return nil
}
func (f *fakeErrors) SetGroupSnooze(context.Context, domain.OrgID, domain.ProjectID, string, *time.Time) error {
	return nil
}
func (f *fakeErrors) SetGroupIssueURL(context.Context, domain.OrgID, domain.ProjectID, string, string) error {
	return nil
}
func (f *fakeErrors) SetGroupAlertRule(context.Context, domain.OrgID, domain.ProjectID, string, *int, *int, *domain.RoutingKeyID) error {
	return nil
}
func (f *fakeErrors) ListGroupsWithThreshold(context.Context, domain.OrgID, time.Time) ([]domain.ErrorGroup, error) {
	return nil, nil
}
func (f *fakeErrors) CountGroupEventsSince(context.Context, domain.OrgID, domain.ProjectID, string, time.Time) (int64, error) {
	return 0, nil
}
func (f *fakeErrors) RecordErrorTimeline(context.Context, domain.OrgID, domain.ProjectID, string, string, *domain.UserID, *domain.UserID, string, time.Time) error {
	return nil
}
func (f *fakeErrors) ListErrorTimeline(context.Context, domain.OrgID, domain.ProjectID, string, int) ([]domain.ErrorGroupTimelineEntry, error) {
	return nil, nil
}

type fakeTxs struct {
	stats []domain.EndpointStat
}

func (f *fakeTxs) IngestTransaction(context.Context, *domain.TransactionEvent) error { return nil }
func (f *fakeTxs) ListEndpointStats(_ context.Context, _ domain.EndpointStatQuery) ([]domain.EndpointStat, error) {
	return f.stats, nil
}
func (f *fakeTxs) RollupTransactionsBefore(context.Context, time.Time) error { return nil }

// --- Tests ---

func TestGenerate_HappyPathPicksTopSignals(t *testing.T) {
	now := time.Date(2026, 5, 17, 9, 0, 0, 0, time.UTC)
	weekAgo := now.Add(-7 * 24 * time.Hour)

	project := &domain.Project{ID: "p_1", OrgID: "o_1", Name: "Shop", CreatedAt: now.Add(-30 * 24 * time.Hour)}

	stats := []domain.EndpointStat{
		// Slow + above floor → should land in slower.
		{Name: "/checkout", Method: "GET", Hits: 500, AvgMs: 80, PrevAvgMs: 40, HasPrev: true},
		// Below volume floor → ignored even though it doubled.
		{Name: "/admin", Method: "GET", Hits: 5, AvgMs: 200, PrevAvgMs: 100, HasPrev: true},
		// No baseline → can still appear in errorUp.
		{Name: "/api/orders", Method: "POST", Hits: 200, AvgMs: 12, ErrorRate: 1.0},
		// Stable → ignored.
		{Name: "/", Method: "GET", Hits: 10000, AvgMs: 3, PrevAvgMs: 3, HasPrev: true},
	}

	groups := []domain.ErrorGroup{
		{ProjectID: "p_1", GroupKey: "g_new", Title: "NewError: oops", FirstSeen: now.Add(-2 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour), EventCount: 30},
		{ProjectID: "p_1", GroupKey: "g_resurf", Title: "Resurfaced: ohno", FirstSeen: now.Add(-60 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour), EventCount: 12},
		{ProjectID: "p_1", GroupKey: "g_ongoing", Title: "Ongoing: meh", FirstSeen: now.Add(-60 * 24 * time.Hour), LastSeen: now.Add(-1 * time.Hour), EventCount: 999},
	}
	prior := map[string]time.Time{
		"g_resurf":  now.Add(-15 * 24 * time.Hour), // 15d ago → gap of ~13d ≥ 48h → RESURFACED
		"g_ongoing": now.Add(-3 * 24 * time.Hour),  // gap of ~1d < 48h → not resurfaced
	}

	mons := []domain.PingMonitor{
		{ID: "m_late", Name: "nightly-backup", Kind: "cron", ExpectedEvery: time.Hour, GraceWindow: 5 * time.Minute, CreatedAt: weekAgo},
		{ID: "m_ok", Name: "hourly-rollup", Kind: "cron", ExpectedEvery: time.Hour, GraceWindow: 5 * time.Minute, CreatedAt: weekAgo},
	}
	pings := map[domain.PingMonitorID]*domain.PingEvent{
		"m_late": {Timestamp: now.Add(-3 * time.Hour)}, // very late
		"m_ok":   {Timestamp: now.Add(-30 * time.Minute)},
	}

	s := Stores{
		Meta:   &fakeMeta{project: project, mons: mons},
		Errors: &fakeErrors{groups: groups, prior: prior, releases: []domain.ProjectRelease{{Release: "v1.2.3", FirstSeenAt: now.Add(-1 * time.Hour)}}},
		Txs:    &fakeTxs{stats: stats},
		Events: &fakeEvents{pings: pings},
	}
	d, err := Generate(context.Background(), s, "o_1", "p_1", now)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(d.EndpointsSlower) != 1 || d.EndpointsSlower[0].Name != "/checkout" {
		t.Fatalf("Slower picked wrong: %+v", d.EndpointsSlower)
	}
	if len(d.EndpointsErrorUp) != 1 || d.EndpointsErrorUp[0].Name != "/api/orders" {
		t.Fatalf("ErrorUp picked wrong: %+v", d.EndpointsErrorUp)
	}
	if len(d.NewGroups) != 1 || d.NewGroups[0].GroupKey != "g_new" {
		t.Fatalf("NewGroups: %+v", d.NewGroups)
	}
	if len(d.ResurfacedGroups) != 1 || d.ResurfacedGroups[0].GroupKey != "g_resurf" {
		t.Fatalf("ResurfacedGroups: %+v", d.ResurfacedGroups)
	}
	if len(d.CronsDegraded) != 1 || d.CronsDegraded[0].Name != "nightly-backup" {
		t.Fatalf("CronsDegraded: %+v", d.CronsDegraded)
	}
	if !d.HasAnySignal {
		t.Fatalf("HasAnySignal=false on a digest with regressions — wrong")
	}
	if len(d.Releases) != 1 {
		t.Fatalf("Releases: %+v", d.Releases)
	}
}

func TestGenerate_QuietWeekHasNoSignal(t *testing.T) {
	now := time.Date(2026, 5, 17, 9, 0, 0, 0, time.UTC)
	project := &domain.Project{ID: "p_1", OrgID: "o_1", Name: "Quiet", CreatedAt: now.Add(-30 * 24 * time.Hour)}
	s := Stores{
		Meta:   &fakeMeta{project: project},
		Errors: &fakeErrors{},
		Txs:    &fakeTxs{},
		Events: &fakeEvents{},
	}
	d, err := Generate(context.Background(), s, "o_1", "p_1", now)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if d.HasAnySignal {
		t.Fatalf("HasAnySignal should be false on a quiet week")
	}
	if d.HostsSummary != "No hosts reporting." {
		t.Fatalf("HostsSummary on empty hosts: %q", d.HostsSummary)
	}
}

func TestClassifyEndpoints_VolumeFloorKillsNoise(t *testing.T) {
	// "Δ +400% on /admin with 3 hits" — the canonical false positive.
	stats := []domain.EndpointStat{
		{Name: "/admin", Hits: 3, AvgMs: 500, PrevAvgMs: 100, HasPrev: true},
	}
	slower, _ := classifyEndpoints(stats)
	if len(slower) != 0 {
		t.Fatalf("low-volume row should be suppressed; got %+v", slower)
	}
}

func (f *fakeTxs) RollupTransactionsBetween(context.Context, time.Time, time.Time) error {
	return nil
}

func (f *fakeTxs) IngestTransactionBatch(context.Context, []*domain.TransactionEvent) error {
	return nil
}

// ListProjectHosts mirrors the store: owned hosts plus linked ones. The fake
// has no links, so it returns the owned list — which is exactly the case that
// used to be the only one the digest handled.
func (f *fakeMeta) ListProjectHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (domain.ProjectHostView, error) {
	hosts, err := f.ListHosts(ctx, orgID, projectID)
	return domain.ProjectHostView{Hosts: hosts, LinkedIDs: map[string]bool{}}, err
}

func (f *fakeEvents) ListLatestVitalsForAgents(context.Context, domain.OrgID, []string) ([]domain.HostVitalsLatest, error) {
	return nil, nil
}

func (f *fakeErrors) BucketErrorsForGroups(context.Context, domain.OrgID, domain.ProjectID, []string, time.Time, time.Time, int) (map[string][]uint32, error) {
	return nil, nil
}
