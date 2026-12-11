// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// clockRecordingMeta wraps the package's fakeEscalatorMeta (escalator_test.go)
// and overrides ResolveOnCall so a test can see the `at` argument the escalator
// hands it. Everything else falls through to the embedded fake.
type clockRecordingMeta struct {
	*fakeEscalatorMeta
	resolveOnCall func(context.Context, domain.OrgID, domain.RotationID, int, time.Time) (*domain.UserID, error)
}

func (m *clockRecordingMeta) ResolveOnCall(ctx context.Context, orgID domain.OrgID, rotationID domain.RotationID, offset int, at time.Time) (*domain.UserID, error) {
	return m.resolveOnCall(ctx, orgID, rotationID, offset, at)
}

// TestEscalatorResolvesOnCallAtTickClock pins the clock the escalator hands
// to ResolveOnCall. It must be the tick's `now`, not the wall clock, or a
// test that advances a fake clock across a rotation handoff pages the wrong
// person while the real code looks correct.
func TestEscalatorResolvesOnCallAtTickClock(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC) // far from wall clock
	var gotAt time.Time

	// One open alert, one policy whose first stage has an on-call target.
	alert := domain.Alert{
		ID: "al_clock", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "clock",
		OpenedAt: now, LastFiredAt: now,
	}
	meta := &clockRecordingMeta{
		fakeEscalatorMeta: newFakeMeta(
			[]domain.Alert{alert},
			policyWithStages(stageOnCall(0, domain.OnCallTarget{RotationID: "rot1", Offset: 0})),
		).withUsers(testUser("u1", "u1@x")),
	}
	meta.resolveOnCall = func(_ context.Context, _ domain.OrgID, _ domain.RotationID, _ int, at time.Time) (*domain.UserID, error) {
		gotAt = at
		uid := domain.UserID("u1")
		return &uid, nil
	}

	e := NewEscalator(meta, NewRegistry(), 0, "http://x")
	e.Tick(context.Background(), now)

	if gotAt.IsZero() {
		t.Fatal("ResolveOnCall was never called — the on-call stage did not dispatch")
	}
	if !gotAt.Equal(now) {
		t.Fatalf("ResolveOnCall at = %v, want tick now %v", gotAt, now)
	}
}
