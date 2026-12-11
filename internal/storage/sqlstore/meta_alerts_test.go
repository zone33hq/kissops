// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// mustCreateDefaultPolicy creates a minimal default escalation policy for tests
// that open new alerts (which require PolicyID to be set).
func mustCreateDefaultPolicy(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID, id domain.EscalationPolicyID) {
	t.Helper()
	if err := m.UpsertEscalationPolicy(ctx, &domain.EscalationPolicy{
		ID:        id,
		OrgID:     orgID,
		Name:      "default",
		IsDefault: true,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("mustCreateDefaultPolicy: %v", err)
	}
}

func TestOpenAlert_NewThenDedupBump(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")

	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)
	a := &domain.Alert{
		ID: "al_1", OrgID: "o1", ProjectID: "p1",
		Source: domain.AlertSourceIngest, Severity: domain.SeverityError,
		Title: "DB master down", DedupKey: "db-master-1",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}
	res, err := m.OpenAlert(ctx, a)
	if err != nil {
		t.Fatalf("first OpenAlert: %v", err)
	}
	if !res.Opened {
		t.Fatalf("first call must Open=true")
	}

	// Re-firing same dedup key → bump, not new row.
	// Note: dedup bump does NOT require PolicyID to be set; policy_id is
	// left unchanged on the existing row.
	a2 := &domain.Alert{
		ID: "al_2", OrgID: "o1", ProjectID: "p1",
		Source: domain.AlertSourceIngest, Severity: domain.SeverityCritical,
		Title: "DB master down", DedupKey: "db-master-1",
		OpenedAt: now.Add(5 * time.Minute), LastFiredAt: now.Add(5 * time.Minute),
		// PolicyID intentionally omitted — dedup path must not require it.
	}
	res2, err := m.OpenAlert(ctx, a2)
	if err != nil {
		t.Fatalf("second OpenAlert: %v", err)
	}
	if res2.Opened {
		t.Fatalf("second call must Open=false (dedup bump)")
	}
	if res2.Alert.ID != "al_1" {
		t.Fatalf("expected reuse of al_1, got %s", res2.Alert.ID)
	}
	if res2.Alert.FiredCount != 2 {
		t.Fatalf("FiredCount=%d want 2", res2.Alert.FiredCount)
	}
	if !res2.Alert.LastFiredAt.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("last_fired_at not updated: %v", res2.Alert.LastFiredAt)
	}
}

func TestResolveReleasesDedupKey(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)

	a := &domain.Alert{
		ID: "al_1", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "x", DedupKey: "k",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}
	_, _ = m.OpenAlert(ctx, a)

	// Resolve the first alert.
	if err := m.ResolveAlert(ctx, "o1", "al_1", nil, now.Add(time.Minute), "manual"); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	// Same dedup key fires again → must create a fresh row.
	a2 := &domain.Alert{
		ID: "al_2", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "x", DedupKey: "k",
		OpenedAt: now.Add(2 * time.Minute), LastFiredAt: now.Add(2 * time.Minute),
		PolicyID: "ep_1",
	}
	res, err := m.OpenAlert(ctx, a2)
	if err != nil {
		t.Fatalf("re-open after resolve: %v", err)
	}
	if !res.Opened || res.Alert.ID != "al_2" {
		t.Fatalf("re-fire after resolve must create new row, got Opened=%v ID=%s", res.Opened, res.Alert.ID)
	}
}

func TestAckDoesNotBlockAutoResolve(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)

	a := &domain.Alert{
		ID: "al_1", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "x", DedupKey: "k",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}
	_, _ = m.OpenAlert(ctx, a)
	if err := m.AckAlert(ctx, "o1", "al_1", "u1", now.Add(time.Minute)); err != nil {
		t.Fatalf("ack: %v", err)
	}
	uid := domain.UserID("u1")
	if err := m.ResolveAlert(ctx, "o1", "al_1", &uid, now.Add(2*time.Minute), "cleared"); err != nil {
		t.Fatalf("resolve after ack: %v", err)
	}
	got, _ := m.GetAlert(ctx, "o1", "al_1")
	if got.Status != domain.AlertStatusResolved {
		t.Fatalf("status=%s want resolved", got.Status)
	}
	if got.AckedBy == nil || *got.AckedBy != "u1" {
		t.Fatalf("ack info lost: %+v", got)
	}
}

func TestListOpenAlertsTenantIsolation(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	mustCreateDefaultPolicy(t, ctx, m, "o2", "ep_2")
	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)

	_, _ = m.OpenAlert(ctx, &domain.Alert{ID: "a1", OrgID: "o1", Source: domain.AlertSourceTrigger, Severity: domain.SeverityError, Title: "A", DedupKey: "ka", OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1"})
	_, _ = m.OpenAlert(ctx, &domain.Alert{ID: "b1", OrgID: "o2", Source: domain.AlertSourceTrigger, Severity: domain.SeverityError, Title: "B", DedupKey: "kb", OpenedAt: now, LastFiredAt: now, PolicyID: "ep_2"})

	got, _ := m.ListOpenAlerts(ctx, "o1")
	if len(got) != 1 || got[0].ID != "a1" {
		t.Fatalf("tenant leak: %+v", got)
	}
}

func TestResolveByDedupKey(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 5, 14, 10, 0, 0, 0, time.UTC)

	_, _ = m.OpenAlert(ctx, &domain.Alert{ID: "a1", OrgID: "o1", Source: domain.AlertSourceIngest, Severity: domain.SeverityError, Title: "x", DedupKey: "wazuh-rule-99", OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1"})
	if err := m.ResolveAlertByDedupKey(ctx, "o1", "", "wazuh-rule-99", now.Add(time.Minute), "external"); err != nil {
		t.Fatalf("resolve by dedup: %v", err)
	}
	got, _ := m.GetAlert(ctx, "o1", "a1")
	if got.Status != domain.AlertStatusResolved || got.ResolvedReason != "external" {
		t.Fatalf("not resolved: %+v", got)
	}
}

// TestAlertDedupIsPerProject: a dedup key is matched within its project — two
// projects, and an alert with no project, each hold an open alert of the same
// key at once, bump only their own, and resolve only their own. The Postgres
// run of the same case is internal/storage/postgres/alert_dedup_test.go.
func TestAlertDedupIsPerProject(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 9, 11, 10, 0, 0, 0, time.UTC)

	open := func(id domain.AlertID, project domain.ProjectID) *domain.OpenAlertResult {
		t.Helper()
		res, err := m.OpenAlert(ctx, &domain.Alert{
			ID: id, OrgID: "o1", ProjectID: project, Source: domain.AlertSourceIngest,
			Severity: domain.SeverityError, Title: "db down", DedupKey: "db-down",
			OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
		})
		if err != nil {
			t.Fatalf("OpenAlert %s (project %q): %v", id, project, err)
		}
		return res
	}
	get := func(id domain.AlertID) *domain.Alert {
		t.Helper()
		a, err := m.GetAlert(ctx, "o1", id)
		if err != nil {
			t.Fatalf("GetAlert %s: %v", id, err)
		}
		return a
	}

	for _, c := range []struct {
		id      domain.AlertID
		project domain.ProjectID
		want    domain.AlertID // the alert the call opens or bumps
		opened  bool
	}{
		{"al_p1", "p1", "al_p1", true},
		{"al_p2", "p2", "al_p2", true},
		{"al_none", "", "al_none", true},
		{"al_p1_again", "p1", "al_p1", false},
		{"al_none_again", "", "al_none", false},
	} {
		if res := open(c.id, c.project); res.Opened != c.opened || res.Alert.ID != c.want {
			t.Errorf("OpenAlert %s (project %q): Opened=%v, alert %s; want Opened=%v, alert %s", c.id, c.project, res.Opened, res.Alert.ID, c.opened, c.want)
		}
	}
	for id, want := range map[domain.AlertID]int64{"al_p1": 2, "al_p2": 1, "al_none": 2} {
		if got := get(id).FiredCount; got != want {
			t.Errorf("%s fired %d times, want %d", id, got, want)
		}
	}

	for project, want := range map[domain.ProjectID]domain.AlertID{"p1": "al_p1", "p2": "al_p2", "": "al_none"} {
		if got, err := m.LookupOpenAlertByDedup(ctx, "o1", project, "db-down"); err != nil || got.ID != want {
			t.Errorf("LookupOpenAlertByDedup(project %q) = %+v, %v; want %s", project, got, err, want)
		}
	}
	if got, err := m.LookupOpenAlertByDedup(ctx, "o1", "p3", "db-down"); got != nil || err == nil {
		t.Errorf("LookupOpenAlertByDedup(project p3) = %+v, %v; want not found", got, err)
	}

	for _, project := range []domain.ProjectID{"p3", "p1", ""} {
		if err := m.ResolveAlertByDedupKey(ctx, "o1", project, "db-down", now, "external"); err != nil {
			t.Fatalf("ResolveAlertByDedupKey(project %q): %v", project, err)
		}
	}
	for id, resolved := range map[domain.AlertID]bool{"al_p1": true, "al_p2": false, "al_none": true} {
		if got := get(id).Status == domain.AlertStatusResolved; got != resolved {
			t.Errorf("%s resolved = %v, want %v", id, got, resolved)
		}
	}
}

func TestNotificationChannelCRUD(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	c := &domain.NotificationChannel{
		ID: "ch_1", OrgID: "o1", Name: "ops-email", Kind: domain.NotifyEmail,
		Config:    map[string]string{"to_address": "ops@example.com"},
		CreatedAt: time.Now().UTC(),
	}
	if err := m.CreateNotificationChannel(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetNotificationChannel(ctx, "o1", "ch_1")
	if err != nil || got == nil || got.Name != "ops-email" || got.Config["to_address"] != "ops@example.com" {
		t.Fatalf("get: %v %+v", err, got)
	}
	list, _ := m.ListNotificationChannels(ctx, "o1")
	if len(list) != 1 {
		t.Fatalf("list len=%d", len(list))
	}
	_ = m.DeleteNotificationChannel(ctx, "o1", "ch_1")
	list, _ = m.ListNotificationChannels(ctx, "o1")
	if len(list) != 0 {
		t.Fatalf("after delete len=%d", len(list))
	}
}

func TestRoutingKeyCRUD(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	k := &domain.RoutingKey{
		ID: "rk_1", OrgID: "o1", ProjectID: "p1", Name: "wazuh",
		Token: "rk_secret", CreatedAt: time.Now().UTC(),
	}
	if err := m.CreateRoutingKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	got, err := m.LookupRoutingKey(ctx, "rk_secret")
	if err != nil || got == nil || got.ID != "rk_1" {
		t.Fatalf("lookup: %v %+v", err, got)
	}
	list, _ := m.ListRoutingKeys(ctx, "o1", "p1")
	if len(list) != 1 {
		t.Fatalf("list len=%d", len(list))
	}
	_ = m.RevokeRoutingKey(ctx, "o1", "rk_1", time.Now().UTC())
	got, err = m.LookupRoutingKey(ctx, "rk_secret")
	if err == nil && got != nil && got.RevokedAt == nil {
		t.Fatalf("revoke didn't stick: %+v", got)
	}
}

func TestEscalationPolicyDefault(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	p := &domain.EscalationPolicy{
		ID: "ep_1", OrgID: "o1", Name: "default", IsDefault: true,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{"ch_1", "ch_2"}},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := m.UpsertEscalationPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetDefaultEscalationPolicy(ctx, "o1")
	if err != nil || got == nil {
		t.Fatalf("get default: %v %+v", err, got)
	}
	if len(got.Stages) != 1 {
		t.Fatalf("expected 1 stage, got %d", len(got.Stages))
	}
	if len(got.Stages[0].ChannelIDs) != 2 || got.Stages[0].ChannelIDs[0] != "ch_1" {
		t.Fatalf("stage[0] channel IDs wrong: %+v", got.Stages[0].ChannelIDs)
	}
}

func TestEscalationPolicyRoundtrip_OnCallTargets(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	p := &domain.EscalationPolicy{
		ID: "ep_oncall", OrgID: "o1", Name: "on-call ladder", IsDefault: false,
		Stages: []domain.EscalationStage{
			{
				DelaySeconds: 0,
				ChannelIDs:   []domain.NotificationChannelID{"ch_slack"},
				OnCallTargets: []domain.OnCallTarget{
					{RotationID: "rot_backend", Offset: 0}, // primary
				},
			},
			{
				DelaySeconds: 600,
				OnCallTargets: []domain.OnCallTarget{
					{RotationID: "rot_backend", Offset: 0},
					{RotationID: "rot_backend", Offset: 1}, // secondary
				},
			},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := m.UpsertEscalationPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetEscalationPolicy(ctx, "o1", "ep_oncall")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Stages) != 2 {
		t.Fatalf("stages = %d, want 2", len(got.Stages))
	}
	if len(got.Stages[0].OnCallTargets) != 1 || got.Stages[0].OnCallTargets[0].RotationID != "rot_backend" {
		t.Errorf("stage[0].OnCallTargets lost: %+v", got.Stages[0].OnCallTargets)
	}
	if len(got.Stages[1].OnCallTargets) != 2 || got.Stages[1].OnCallTargets[1].Offset != 1 {
		t.Errorf("stage[1].OnCallTargets lost: %+v", got.Stages[1].OnCallTargets)
	}
}

func TestEscalationPolicyRoundtrip_Stages(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	p := &domain.EscalationPolicy{
		ID: "ep_stages", OrgID: "o1", Name: "three-stage", IsDefault: false,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{"ch_a"}, UserIDs: []domain.UserID{"u_1"}},
			{DelaySeconds: 300, ChannelIDs: []domain.NotificationChannelID{"ch_b", "ch_c"}, UserIDs: nil},
			{DelaySeconds: 900, ChannelIDs: nil, UserIDs: []domain.UserID{"u_2", "u_3"}},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := m.UpsertEscalationPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	// Read back via ListEscalationPolicies.
	list, err := m.ListEscalationPolicies(ctx, "o1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(list))
	}
	got := list[0]
	if len(got.Stages) != 3 {
		t.Fatalf("expected 3 stages, got %d: %+v", len(got.Stages), got.Stages)
	}
	if got.Stages[0].DelaySeconds != 0 || got.Stages[0].ChannelIDs[0] != "ch_a" {
		t.Errorf("stage[0] wrong: %+v", got.Stages[0])
	}
	if got.Stages[1].DelaySeconds != 300 || len(got.Stages[1].ChannelIDs) != 2 {
		t.Errorf("stage[1] wrong: %+v", got.Stages[1])
	}
	if got.Stages[2].DelaySeconds != 900 || len(got.Stages[2].UserIDs) != 2 {
		t.Errorf("stage[2] wrong: %+v", got.Stages[2])
	}
}

func TestAlertStageCursor_DefaultZero(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 5, 15, 10, 0, 0, 0, time.UTC)
	a := &domain.Alert{
		ID: "al_sc1", OrgID: "o1", Source: domain.AlertSourceIngest,
		Severity: domain.SeverityError, Title: "cursor test", DedupKey: "sc-1",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}
	res, err := m.OpenAlert(ctx, a)
	if err != nil {
		t.Fatalf("OpenAlert: %v", err)
	}
	if res.Alert.StageCursor != 0 {
		t.Errorf("StageCursor=%d want 0", res.Alert.StageCursor)
	}
	if res.Alert.LastStageFiredAt != nil {
		t.Errorf("LastStageFiredAt should be nil on new alert, got %v", res.Alert.LastStageFiredAt)
	}
}

func TestAdvanceEscalationCursor(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 5, 15, 10, 0, 0, 0, time.UTC)
	a := &domain.Alert{
		ID: "al_adv", OrgID: "o1", Source: domain.AlertSourceIngest,
		Severity: domain.SeverityError, Title: "advance test", DedupKey: "adv-1",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}
	if _, err := m.OpenAlert(ctx, a); err != nil {
		t.Fatalf("OpenAlert: %v", err)
	}
	fireTime := now.Add(5 * time.Minute)
	if err := m.AdvanceEscalationCursor(ctx, "o1", "al_adv", fireTime); err != nil {
		t.Fatalf("AdvanceEscalationCursor: %v", err)
	}
	got, err := m.GetAlert(ctx, "o1", "al_adv")
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}
	if got.StageCursor != 1 {
		t.Errorf("StageCursor=%d want 1", got.StageCursor)
	}
	if got.LastStageFiredAt == nil {
		t.Fatal("LastStageFiredAt is nil after advance")
	}
	if !got.LastStageFiredAt.Equal(fireTime) {
		t.Errorf("LastStageFiredAt=%v want %v", got.LastStageFiredAt, fireTime)
	}
}

// TestListOpenAlertsForMonitors: three monitors, two have open alerts (one
// open, one acked — both qualify), one has a resolved alert (must NOT
// appear), and one has no alert at all. Map should contain exactly the two
// non-resolved entries, keyed by MonitorID.
func TestListOpenAlertsForMonitors(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	now := time.Now().UTC()

	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")

	// Open alert on m1
	mid1 := domain.PingMonitorID("mon_uptime_1")
	if _, err := m.OpenAlert(ctx, &domain.Alert{
		ID: "al_open", OrgID: "o1", Source: domain.AlertSourceTrigger,
		TriggerKind: "uptime_down", Severity: domain.SeverityCritical,
		Title: "down", DedupKey: "uptime_down:mon_uptime_1",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
		MonitorID: &mid1,
	}); err != nil {
		t.Fatalf("OpenAlert m1: %v", err)
	}

	// Acked alert on m2 (still counts as "not resolved")
	mid2 := domain.PingMonitorID("mon_cron_2")
	if _, err := m.OpenAlert(ctx, &domain.Alert{
		ID: "al_acked", OrgID: "o1", Source: domain.AlertSourceTrigger,
		TriggerKind: "cron_missed", Severity: domain.SeverityError,
		Title: "late", DedupKey: "cron_missed:mon_cron_2",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
		MonitorID: &mid2,
	}); err != nil {
		t.Fatalf("OpenAlert m2: %v", err)
	}
	if err := m.AckAlert(ctx, "o1", "al_acked", "u_dev", now); err != nil {
		t.Fatalf("AckAlert: %v", err)
	}

	// Resolved alert on m3 — must NOT show up in the map
	mid3 := domain.PingMonitorID("mon_uptime_3")
	if _, err := m.OpenAlert(ctx, &domain.Alert{
		ID: "al_resolved", OrgID: "o1", Source: domain.AlertSourceTrigger,
		TriggerKind: "uptime_down", Severity: domain.SeverityCritical,
		Title: "was-down", DedupKey: "uptime_down:mon_uptime_3",
		OpenedAt: now.Add(-time.Hour), LastFiredAt: now.Add(-time.Hour), PolicyID: "ep_1",
		MonitorID: &mid3,
	}); err != nil {
		t.Fatalf("OpenAlert m3: %v", err)
	}
	if err := m.ResolveAlert(ctx, "o1", "al_resolved", nil, now, "external"); err != nil {
		t.Fatalf("ResolveAlert: %v", err)
	}

	// Query for all 4 (m4 has no alert at all)
	mid4 := domain.PingMonitorID("mon_no_alerts")
	got, err := m.ListOpenAlertsForMonitors(ctx, "o1", []domain.PingMonitorID{mid1, mid2, mid3, mid4})
	if err != nil {
		t.Fatalf("ListOpenAlertsForMonitors: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 entries (m1 open, m2 acked), got %d: %+v", len(got), got)
	}
	if a, ok := got[mid1]; !ok {
		t.Errorf("missing m1")
	} else if a.ID != "al_open" {
		t.Errorf("m1 wrong alert: %s", a.ID)
	}
	if a, ok := got[mid2]; !ok {
		t.Errorf("missing m2")
	} else if a.ID != "al_acked" {
		t.Errorf("m2 wrong alert: %s", a.ID)
	}
	if _, ok := got[mid3]; ok {
		t.Errorf("resolved alert should NOT appear in open-alerts map")
	}
	if _, ok := got[mid4]; ok {
		t.Errorf("monitor with no alert should NOT appear")
	}
}
