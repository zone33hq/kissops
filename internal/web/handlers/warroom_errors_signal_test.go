// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// The Errors card used to turn the Warroom header yellow as soon as one group
// had status "open", regardless of age, snooze or owner. On any real app that
// is always true, so the header carried no signal. The rule is now: warn on
// what changed and nobody handled — a NEW (first seen < 7 d) or RESURFACED
// (fired after a 48 h silence) group that is open, not snoozed and not
// assigned. Background noise that fires every day for weeks is not a change.

func TestErrorsSignal_SteadyNoiseIsNotAWarning(t *testing.T) {
	now := time.Now().UTC()
	groups := []domain.ErrorGroup{
		{GroupKey: "noise", Status: "open", FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-time.Minute)},
	}
	// Fired continuously: the last event before the 48 h cutoff sits right at it.
	prior := map[string]time.Time{"noise": now.Add(-49 * time.Hour)}
	s := errorsSignal(groups, prior, now)
	if s.New != 0 || s.Regressed != 0 {
		t.Fatalf("steady noise classified as new=%d regressed=%d", s.New, s.Regressed)
	}
	if s.Unhandled() {
		t.Fatal("steady noise must not drive the header to WARNING")
	}
}

func TestErrorsSignal_NewGroupWarns(t *testing.T) {
	now := time.Now().UTC()
	groups := []domain.ErrorGroup{
		{GroupKey: "fresh", Status: "open", FirstSeen: now.Add(-2 * time.Hour), LastSeen: now},
	}
	s := errorsSignal(groups, nil, now)
	if s.New != 1 || !s.Unhandled() {
		t.Fatalf("a group first seen 2h ago must count as new and unhandled, got %+v", s)
	}
}

func TestErrorsSignal_ResurfacedGroupWarns(t *testing.T) {
	now := time.Now().UTC()
	groups := []domain.ErrorGroup{
		{GroupKey: "back", Status: "open", FirstSeen: now.Add(-30 * 24 * time.Hour), LastSeen: now.Add(-time.Hour)},
	}
	prior := map[string]time.Time{"back": now.Add(-10 * 24 * time.Hour)}
	s := errorsSignal(groups, prior, now)
	if s.Regressed != 1 || !s.Unhandled() {
		t.Fatalf("a group silent for 10 d that fired 1h ago must count as regressed, got %+v", s)
	}
}

func TestErrorsSignal_AssignedCountsAsHandled(t *testing.T) {
	now := time.Now().UTC()
	owner := domain.UserID("u_bob")
	groups := []domain.ErrorGroup{
		{GroupKey: "fresh", Status: "open", FirstSeen: now.Add(-2 * time.Hour), LastSeen: now, AssigneeUser: &owner},
	}
	s := errorsSignal(groups, nil, now)
	if s.New != 1 {
		t.Fatalf("assigning does not stop a group being new, got %+v", s)
	}
	if s.Handled != 1 || s.Unhandled() {
		t.Fatalf("an assigned new group is handled: someone owns it, got %+v", s)
	}
}

// End-to-end through the real store: a snoozed group must not reach the
// card at all (the old query ignored snoozed_until), and a month-old steady
// group leaves the card green while a fresh one turns it to NEW.
func TestWarroomErrorsCard_SnoozeAndNoiseLeaveItGreen(t *testing.T) {
	h, meta, events, orgID, pid := newWarroomFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := meta.CreateIngestToken(ctx, &domain.IngestToken{
		ID: "tok_1", OrgID: orgID, ProjectID: pid, Token: "sk_test", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateIngestToken: %v", err)
	}

	ingest := func(id, key string, at time.Time) {
		t.Helper()
		if err := events.IngestError(ctx, &domain.ErrorEvent{
			ID: id, OrgID: orgID, ProjectID: pid, GroupKey: key,
			Timestamp: at, Level: "error", Message: key,
		}); err != nil {
			t.Fatalf("IngestError %s: %v", id, err)
		}
	}
	// Noise: fires every day for a month.
	for d := 0; d < 30; d++ {
		ingest(fmt.Sprintf("noise_%d", d), "noise", now.Add(-time.Duration(d)*24*time.Hour-time.Minute))
	}
	// A snoozed fresh group.
	ingest("snz", "snoozed", now.Add(-time.Hour))
	until := now.Add(24 * time.Hour)
	if err := events.SetGroupSnooze(ctx, orgID, pid, "snoozed", &until); err != nil {
		t.Fatalf("snooze: %v", err)
	}

	c := h.errorsCard(ctx, orgID, pid, now)
	if c.BadgeKind != "ok" {
		t.Fatalf("noise + snoozed group: badge = %s/%s secondary=%q, want ok", c.BadgeKind, c.BadgeLabel, c.Secondary)
	}
	if !strings.Contains(c.Secondary, "open") {
		t.Fatalf("secondary should still admit there are open groups, got %q", c.Secondary)
	}

	// Now a fresh, unhandled group lands.
	ingest("fresh1", "fresh", now.Add(-10*time.Minute))
	c = h.errorsCard(ctx, orgID, pid, now)
	if c.BadgeKind != "warn" || c.BadgeLabel != "NEW" {
		t.Fatalf("fresh group: badge = %s/%s, want warn/NEW", c.BadgeKind, c.BadgeLabel)
	}

	// Assigning it clears the warning.
	owner := domain.UserID("u_admin")
	if err := events.SetGroupAssignee(ctx, orgID, pid, "fresh", &owner); err != nil {
		t.Fatalf("assign: %v", err)
	}
	c = h.errorsCard(ctx, orgID, pid, now)
	if c.BadgeKind != "ok" {
		t.Fatalf("assigned fresh group: badge = %s/%s secondary=%q, want ok", c.BadgeKind, c.BadgeLabel, c.Secondary)
	}
}
