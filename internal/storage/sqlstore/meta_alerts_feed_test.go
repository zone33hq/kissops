// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func feedTestAlert(t *testing.T, ctx context.Context, m *MetaStore, org domain.OrgID, id domain.AlertID, policy domain.EscalationPolicyID, openedAt time.Time) {
	t.Helper()
	a := &domain.Alert{
		ID: id, OrgID: org, Source: domain.AlertSourceTrigger,
		Severity: domain.SeverityError, Title: string(id), DedupKey: string(id),
		OpenedAt: openedAt, LastFiredAt: openedAt, PolicyID: policy,
	}
	if _, err := m.OpenAlert(ctx, a); err != nil {
		t.Fatalf("OpenAlert %s: %v", id, err)
	}
}

func TestListAlertsOpenedSince(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	seedOrgWithUser(t, ctx, m, "o1", "u_alice", "alice@example.com")
	seedOrgWithUser(t, ctx, m, "o2", "u_eve", "eve@example.com")
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")
	mustCreateDefaultPolicy(t, ctx, m, "o2", "ep_2")

	t0 := time.Date(2026, 10, 7, 10, 0, 0, 0, time.UTC)
	feedTestAlert(t, ctx, m, "o1", "al_old", "ep_1", t0.Add(-time.Hour))
	feedTestAlert(t, ctx, m, "o1", "al_edge", "ep_1", t0) // exactly at since: included
	feedTestAlert(t, ctx, m, "o1", "al_new", "ep_1", t0.Add(time.Minute))
	feedTestAlert(t, ctx, m, "o1", "al_acked", "ep_1", t0.Add(2*time.Minute))
	feedTestAlert(t, ctx, m, "o2", "al_other_org", "ep_2", t0.Add(time.Minute))
	if err := m.AckAlert(ctx, "o1", "al_acked", "u_alice", t0.Add(3*time.Minute)); err != nil {
		t.Fatalf("AckAlert: %v", err)
	}

	got, err := m.ListAlertsOpenedSince(ctx, "o1", t0, 20)
	if err != nil {
		t.Fatalf("ListAlertsOpenedSince: %v", err)
	}
	var ids []string
	for _, a := range got {
		ids = append(ids, string(a.ID))
	}
	want := []string{"al_new", "al_edge"} // newest first; old, acked and other-org excluded
	if len(ids) != len(want) || ids[0] != want[0] || ids[1] != want[1] {
		t.Fatalf("ids = %v, want %v", ids, want)
	}

	limited, err := m.ListAlertsOpenedSince(ctx, "o1", t0, 1)
	if err != nil || len(limited) != 1 || limited[0].ID != "al_new" {
		t.Fatalf("limit 1 = %+v, %v; want just al_new", limited, err)
	}
}

func TestListTimelineForUserSince(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)

	seedOrgWithUser(t, ctx, m, "o1", "u_alice", "alice@example.com")
	mustCreateDefaultPolicy(t, ctx, m, "o1", "ep_1")

	t0 := time.Date(2026, 10, 7, 10, 0, 0, 0, time.UTC)
	// The alert opened an hour before the window. The page reached alice at a
	// late stage, inside the window: the query follows the entry, not the alert.
	feedTestAlert(t, ctx, m, "o1", "al_1", "ep_1", t0.Add(-time.Hour))

	alice, bob := domain.UserID("u_alice"), domain.UserID("u_bob")
	rec := func(kind string, target *domain.UserID, at time.Time) {
		t.Helper()
		if err := m.RecordTimeline(ctx, "al_1", "o1", kind, nil, target, "stage 1 · email", at); err != nil {
			t.Fatalf("RecordTimeline %s: %v", kind, err)
		}
	}
	rec(domain.TimelineKindNotified, &alice, t0.Add(-30*time.Minute))   // before the window
	rec(domain.TimelineKindNotified, &alice, t0.Add(time.Minute))       // wanted
	rec(domain.TimelineKindAssigned, &alice, t0.Add(2*time.Minute))     // wanted
	rec(domain.TimelineKindNotifyFailed, &alice, t0.Add(3*time.Minute)) // wrong kind
	rec(domain.TimelineKindNotified, &bob, t0.Add(time.Minute))         // someone else
	rec(domain.TimelineKindNotified, nil, t0.Add(time.Minute))          // a channel

	kinds := []string{domain.TimelineKindNotified, domain.TimelineKindAssigned}
	got, err := m.ListTimelineForUserSince(ctx, "o1", "u_alice", kinds, t0, 20)
	if err != nil {
		t.Fatalf("ListTimelineForUserSince: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(got), got)
	}
	if got[0].Kind != domain.TimelineKindAssigned || got[1].Kind != domain.TimelineKindNotified {
		t.Errorf("kinds = %s, %s; want assigned then notified (newest first)", got[0].Kind, got[1].Kind)
	}
	for _, e := range got {
		if e.AlertID != "al_1" || e.ID == "" || e.TargetID == nil || *e.TargetID != "u_alice" {
			t.Errorf("unexpected entry %+v", e)
		}
	}

	// Another org's caller gets nothing, even for the same user id.
	other, err := m.ListTimelineForUserSince(ctx, "o2", "u_alice", kinds, t0, 20)
	if err != nil || len(other) != 0 {
		t.Fatalf("other org = %+v, %v; want none", other, err)
	}
	// No kinds asked for means nothing, not everything.
	none, err := m.ListTimelineForUserSince(ctx, "o1", "u_alice", nil, t0, 20)
	if err != nil || len(none) != 0 {
		t.Fatalf("nil kinds = %+v, %v; want none", none, err)
	}
}
