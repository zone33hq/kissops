// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// recNotifier records every Send call, in order, for the decision-table tests
// below. Unlike captureNotifier (escalator_test.go) it also exposes the
// channel ID so a test can assert the notified-channel sequence directly.
type recNotifier struct {
	mu   sync.Mutex
	kind domain.NotificationKind
	sent []struct {
		Ch domain.NotificationChannelID
		N  Notification
	}
}

func (r *recNotifier) Kind() domain.NotificationKind { return r.kind }
func (r *recNotifier) Send(_ context.Context, ch domain.NotificationChannel, n Notification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, struct {
		Ch domain.NotificationChannelID
		N  Notification
	}{ch.ID, n})
	return nil
}

// webhookChannel builds a webhook-kind channel. The fixture channels in
// escalator_test.go (emailChannel) are all NotifyEmail; the stage-table below
// needs channel-bound (not user/on-call-bound) targets, so a webhook channel
// keeps the two delivery paths visibly distinct.
func webhookChannel(id domain.NotificationChannelID) *domain.NotificationChannel {
	return &domain.NotificationChannel{
		ID:     id,
		OrgID:  "o1",
		Kind:   domain.NotifyWebhook,
		Config: map[string]string{"url_template": "https://example.com/hook"},
	}
}

func equalChannelIDs(got, want []domain.NotificationChannelID) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestEscalatorStages is the escalation decision table: for a fixed 2-stage
// policy (ch1 @ delay 0, ch2 @ delay 300s), assert the channel-notified
// sequence and cursor-advance count for each control-flow row named in the
// Task 7 brief (fire, delay, ack, resolve, severity gate, idempotence).
func TestEscalatorStages(t *testing.T) {
	t0 := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)
	twoStage := policyWithStages(stage(0, "ch1"), stage(300, "ch2"))

	// Variant for the min-severity row: stage 0 fires for anything >= the
	// back-compat default (warning); stage 1 is gated to critical only. The
	// alert stays at warning throughout, so stage 1 is always skipped.
	gatedStage0 := stage(0, "ch1")
	gatedStage1 := stage(300, "ch2")
	gatedStage1.MinSeverity = domain.SeverityCritical
	gatedPolicy := policyWithStages(gatedStage0, gatedStage1)

	cases := []struct {
		name string
		// policy overrides twoStage when non-nil.
		policy *domain.EscalationPolicy
		ticks  []time.Time
		// mutate, when set, runs once right after the FIRST tick — the ack/
		// resolve rows need the alert to flip state mid-sequence, before the
		// tick that would otherwise fire stage 2.
		mutate       func(m *fakeEscalatorMeta)
		want         []domain.NotificationChannelID
		wantAdvances int
	}{
		{
			name:         "stage 1 fires at t0",
			ticks:        []time.Time{t0},
			want:         []domain.NotificationChannelID{"ch1"},
			wantAdvances: 1,
		},
		{
			name:         "stage 2 fires after delay",
			ticks:        []time.Time{t0, t0.Add(299 * time.Second), t0.Add(300 * time.Second)},
			want:         []domain.NotificationChannelID{"ch1", "ch2"},
			wantAdvances: 2,
		},
		{
			name:  "ack before delay stops stage 2",
			ticks: []time.Time{t0, t0.Add(600 * time.Second)},
			mutate: func(m *fakeEscalatorMeta) {
				m.mu.Lock()
				defer m.mu.Unlock()
				at := t0.Add(10 * time.Second)
				m.open[0].Status = domain.AlertStatusAcked
				m.open[0].AckedAt = &at
			},
			want:         []domain.NotificationChannelID{"ch1"},
			wantAdvances: 1,
		},
		{
			name:  "resolve stops everything",
			ticks: []time.Time{t0, t0.Add(600 * time.Second)},
			mutate: func(m *fakeEscalatorMeta) {
				m.mu.Lock()
				defer m.mu.Unlock()
				at := t0.Add(10 * time.Second)
				m.open[0].Status = domain.AlertStatusResolved
				m.open[0].ResolvedAt = &at
			},
			want:         []domain.NotificationChannelID{"ch1"},
			wantAdvances: 1,
		},
		{
			name:         "stage below min severity is skipped but cursor advances",
			policy:       gatedPolicy,
			ticks:        []time.Time{t0, t0.Add(300 * time.Second)},
			want:         []domain.NotificationChannelID{"ch1"},
			wantAdvances: 2,
		},
		{
			name:         "no re-fire of the same stage on repeated ticks",
			ticks:        []time.Time{t0, t0.Add(time.Second), t0.Add(2 * time.Second)},
			want:         []domain.NotificationChannelID{"ch1"},
			wantAdvances: 1,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &recNotifier{kind: domain.NotifyWebhook}
			reg := NewRegistry(rec)

			policy := c.policy
			if policy == nil {
				policy = twoStage
			}
			alert := domain.Alert{
				ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
				Severity: domain.SeverityWarning, Title: "table test",
				OpenedAt: t0, LastFiredAt: t0, StageCursor: 0,
			}
			meta := newFakeMeta([]domain.Alert{alert}, policy, webhookChannel("ch1"), webhookChannel("ch2"))
			e := NewEscalator(meta, reg, 0, "http://x")

			for i, tickTime := range c.ticks {
				e.Tick(context.Background(), tickTime)
				if i == 0 && c.mutate != nil {
					c.mutate(meta)
				}
			}

			rec.mu.Lock()
			got := make([]domain.NotificationChannelID, len(rec.sent))
			for i, s := range rec.sent {
				got[i] = s.Ch
			}
			rec.mu.Unlock()

			if !equalChannelIDs(got, c.want) {
				t.Errorf("channel sequence = %v, want %v", got, c.want)
			}
			if adv := meta.advanceCallCount(); adv != c.wantAdvances {
				t.Errorf("advance calls = %d, want %d", adv, c.wantAdvances)
			}
		})
	}
}

// TestEscalatorOnCallTargets proves the escalator resolves each stage's
// on-call target at THAT stage's fire time, not a single time computed once
// up front: a rotation handoff between stage 1 and stage 2 must page a
// different person for each stage.
func TestEscalatorOnCallTargets(t *testing.T) {
	t0 := time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)
	handoff := t0.Add(150 * time.Second)

	alert := domain.Alert{
		ID: "al_oncall", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityWarning, Title: "on-call handoff",
		OpenedAt: t0, LastFiredAt: t0, StageCursor: 0,
	}
	policy := policyWithStages(
		stageOnCall(0, domain.OnCallTarget{RotationID: "rot1", Offset: 0}),
		stageOnCall(300, domain.OnCallTarget{RotationID: "rot1", Offset: 0}),
	)
	meta := &clockRecordingMeta{
		fakeEscalatorMeta: newFakeMeta([]domain.Alert{alert}, policy).
			withUsers(testUser("u_a", "a@x"), testUser("u_b", "b@x")),
	}
	meta.resolveOnCall = func(_ context.Context, _ domain.OrgID, _ domain.RotationID, _ int, at time.Time) (*domain.UserID, error) {
		var uid domain.UserID
		if at.Before(handoff) {
			uid = "u_a"
		} else {
			uid = "u_b"
		}
		return &uid, nil
	}

	rec := &recNotifier{kind: domain.NotifyEmail}
	e := NewEscalator(meta, NewRegistry(rec), 0, "http://x")

	e.Tick(context.Background(), t0)                      // stage 1 @ delay 0, before the handoff
	e.Tick(context.Background(), t0.Add(300*time.Second)) // stage 2 @ delay 300s, after the handoff

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.sent) != 2 {
		t.Fatalf("expected 2 sends, got %d: %+v", len(rec.sent), rec.sent)
	}
	if got := rec.sent[0].N.OverrideRecipient; got != "a@x" {
		t.Errorf("stage 1 recipient = %q, want a@x (u_a, pre-handoff)", got)
	}
	if got := rec.sent[1].N.OverrideRecipient; got != "b@x" {
		t.Errorf("stage 2 recipient = %q, want b@x (u_b, post-handoff)", got)
	}
}
