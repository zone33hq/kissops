// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// seedOrgWithUser creates an org + a user + a membership so tenant-scoped
// assignment paths have something to bind to. Returns the user ID.
func seedOrgWithUser(t *testing.T, ctx context.Context, m *MetaStore, orgID domain.OrgID, userID domain.UserID, email string) {
	t.Helper()
	if err := m.CreateOrg(ctx, &domain.Org{ID: orgID, Name: string(orgID), Plan: "saas_pro", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if err := m.CreateUser(ctx, &domain.User{ID: userID, Email: email, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := m.AddMembership(ctx, &domain.Membership{OrgID: orgID, UserID: userID, Role: "responder", JoinedAt: time.Now().UTC(), Source: "manual"}); err != nil {
		t.Fatalf("AddMembership: %v", err)
	}
}

func TestAssign_SetLink_Timeline_Roundtrip(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	seedOrgWithUser(t, ctx, m, "o1", "u_alice", "alice@example.com")
	seedOrgWithUser(t, ctx, m, "o2", "u_eve", "eve@example.com") // cross-tenant attacker
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")

	now := time.Date(2026, 5, 16, 10, 0, 0, 0, time.UTC)
	a := &domain.Alert{
		ID: "al_1", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "db down", DedupKey: "db-1",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}
	if _, err := m.OpenAlert(ctx, a); err != nil {
		t.Fatalf("OpenAlert: %v", err)
	}

	// IsOrgMember sanity.
	if ok, _ := m.IsOrgMember(ctx, "o1", "u_alice"); !ok {
		t.Errorf("u_alice should be in o1")
	}
	if ok, _ := m.IsOrgMember(ctx, "o1", "u_eve"); ok {
		t.Errorf("u_eve must NOT be in o1 (cross-tenant)")
	}

	// Assign + record.
	uid := domain.UserID("u_alice")
	if err := m.AssignAlert(ctx, "o1", "al_1", &uid); err != nil {
		t.Fatalf("AssignAlert: %v", err)
	}
	if err := m.RecordTimeline(ctx, "al_1", "o1", domain.TimelineKindAssigned, &uid, &uid, "", now); err != nil {
		t.Fatalf("RecordTimeline assigned: %v", err)
	}

	got, _ := m.GetAlert(ctx, "o1", "al_1")
	if got.AssignedTo == nil || *got.AssignedTo != "u_alice" {
		t.Fatalf("AssignedTo not persisted: %+v", got.AssignedTo)
	}

	// Set link + record.
	if err := m.SetAlertLink(ctx, "o1", "al_1", "https://jira/KISS-1"); err != nil {
		t.Fatalf("SetAlertLink: %v", err)
	}
	if err := m.RecordTimeline(ctx, "al_1", "o1", domain.TimelineKindLinkSet, &uid, nil, "https://jira/KISS-1", now); err != nil {
		t.Fatalf("RecordTimeline link: %v", err)
	}

	got, _ = m.GetAlert(ctx, "o1", "al_1")
	if got.IncidentLink != "https://jira/KISS-1" {
		t.Errorf("IncidentLink = %q", got.IncidentLink)
	}

	// Comment.
	if err := m.RecordTimeline(ctx, "al_1", "o1", domain.TimelineKindCommented, &uid, nil, "rebooting redis", now); err != nil {
		t.Fatalf("RecordTimeline commented: %v", err)
	}

	// Timeline includes the backfilled 'fired' from the migration as well as
	// the entries we just inserted.
	full, err := m.ListAlertTimeline(ctx, "o1", "al_1", nil)
	if err != nil {
		t.Fatalf("ListAlertTimeline: %v", err)
	}
	kinds := map[string]int{}
	for _, e := range full {
		kinds[e.Kind]++
	}
	for _, want := range []string{
		domain.TimelineKindAssigned,
		domain.TimelineKindLinkSet,
		domain.TimelineKindCommented,
	} {
		if kinds[want] == 0 {
			t.Errorf("timeline missing kind %q (got %v)", want, kinds)
		}
	}

	// Starter view: filter to fired/acked/resolved.
	starterKinds := []string{
		domain.TimelineKindFired,
		domain.TimelineKindAcked,
		domain.TimelineKindResolved,
	}
	filtered, _ := m.ListAlertTimeline(ctx, "o1", "al_1", starterKinds)
	for _, e := range filtered {
		if e.Kind == domain.TimelineKindCommented || e.Kind == domain.TimelineKindAssigned {
			t.Errorf("starter timeline leaked %q", e.Kind)
		}
	}
}

func TestAck_OptimisticConcurrency(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	seedOrgWithUser(t, ctx, m, "o1", "u_a", "a@x.com")
	seedOrgWithUser(t, ctx, m, "o2", "u_b", "b@x.com")
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")

	now := time.Date(2026, 5, 16, 10, 0, 0, 0, time.UTC)
	if _, err := m.OpenAlert(ctx, &domain.Alert{
		ID: "al_1", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "x", DedupKey: "k",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}); err != nil {
		t.Fatal(err)
	}

	// First ack succeeds.
	if err := m.AckAlert(ctx, "o1", "al_1", "u_a", now); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	// Second ack must return ErrAlertAlreadyTransitioned.
	err := m.AckAlert(ctx, "o1", "al_1", "u_a", now.Add(time.Second))
	if !errors.Is(err, domain.ErrAlertAlreadyTransitioned) {
		t.Fatalf("second ack err = %v, want ErrAlertAlreadyTransitioned", err)
	}

	// Resolving an already-resolved alert also surfaces the sentinel.
	uid := domain.UserID("u_a")
	if err := m.ResolveAlert(ctx, "o1", "al_1", &uid, now.Add(time.Minute), "manual"); err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	err = m.ResolveAlert(ctx, "o1", "al_1", &uid, now.Add(2*time.Minute), "manual")
	if !errors.Is(err, domain.ErrAlertAlreadyTransitioned) {
		t.Fatalf("second resolve err = %v, want ErrAlertAlreadyTransitioned", err)
	}
}

func TestBulkUpdateStatus_AndAssign(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	seedOrgWithUser(t, ctx, m, "o1", "u_a", "a@x.com")
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	now := time.Date(2026, 5, 16, 10, 0, 0, 0, time.UTC)

	// Open three alerts.
	for _, dk := range []string{"k1", "k2", "k3"} {
		if _, err := m.OpenAlert(ctx, &domain.Alert{
			ID: domain.AlertID("al_" + dk), OrgID: "o1", Source: domain.AlertSourceTrigger,
			Severity: domain.SeverityError, Title: dk, DedupKey: dk,
			OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
		}); err != nil {
			t.Fatalf("Open %s: %v", dk, err)
		}
	}

	// Bulk-ack all three.
	transitioned, err := m.BulkUpdateStatus(ctx, "o1",
		[]domain.AlertID{"al_k1", "al_k2", "al_k3"},
		[]string{"open"}, "acked", "u_a", now, "")
	if err != nil {
		t.Fatalf("BulkUpdateStatus ack: %v", err)
	}
	if len(transitioned) != 3 {
		t.Errorf("ack transitioned = %d, want 3", len(transitioned))
	}

	// Bulk-resolve only two; the third was already acked, so resolve still
	// applies from {open,acked}.
	transitioned, err = m.BulkUpdateStatus(ctx, "o1",
		[]domain.AlertID{"al_k1", "al_k2"},
		[]string{"open", "acked"}, "resolved", "u_a", now, "manual")
	if err != nil {
		t.Fatalf("BulkUpdateStatus resolve: %v", err)
	}
	if len(transitioned) != 2 {
		t.Errorf("resolve transitioned = %d, want 2", len(transitioned))
	}

	// Re-resolving the already-resolved ones is a no-op (0 rows transition).
	transitioned, err = m.BulkUpdateStatus(ctx, "o1",
		[]domain.AlertID{"al_k1", "al_k2"},
		[]string{"open", "acked"}, "resolved", "u_a", now, "manual")
	if err != nil {
		t.Fatalf("BulkUpdateStatus second resolve: %v", err)
	}
	if len(transitioned) != 0 {
		t.Errorf("second resolve transitioned = %d, want 0", len(transitioned))
	}

	// Bulk-assign the still-acked alert.
	uid := domain.UserID("u_a")
	changed, err := m.BulkAssign(ctx, "o1", []domain.AlertID{"al_k3"}, &uid)
	if err != nil {
		t.Fatalf("BulkAssign: %v", err)
	}
	if len(changed) != 1 {
		t.Errorf("assign changed = %d, want 1", len(changed))
	}
	got, _ := m.GetAlert(ctx, "o1", "al_k3")
	if got.AssignedTo == nil || *got.AssignedTo != "u_a" {
		t.Errorf("AssignedTo not persisted: %+v", got)
	}
}

func TestListAlerts_SinceDaysFilter(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	seedOrgWithUser(t, ctx, m, "o1", "u_a", "a@x.com")
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")

	// One recent, one 30 days old.
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -30)
	if _, err := m.OpenAlert(ctx, &domain.Alert{
		ID: "al_old", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "old", DedupKey: "old",
		OpenedAt: old, LastFiredAt: old, PolicyID: "ep_1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.OpenAlert(ctx, &domain.Alert{
		ID: "al_new", OrgID: "o1", Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: "new", DedupKey: "new",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}); err != nil {
		t.Fatal(err)
	}

	// sinceDays=0 → both.
	all, _ := m.ListAlerts(ctx, "o1", "", 0, 100)
	if len(all) != 2 {
		t.Errorf("sinceDays=0 returned %d, want 2", len(all))
	}
	// sinceDays=7 → only the new one.
	recent, _ := m.ListAlerts(ctx, "o1", "", 7, 100)
	if len(recent) != 1 || recent[0].ID != "al_new" {
		t.Errorf("sinceDays=7 returned %d (%v), want only al_new", len(recent), recent)
	}
}
