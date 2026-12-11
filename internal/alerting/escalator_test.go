// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// captureNotifier records every Send call for assertion.
type captureNotifier struct {
	mu       sync.Mutex
	received []Notification
	channels []domain.NotificationChannel
}

func (c *captureNotifier) Kind() domain.NotificationKind { return domain.NotifyEmail }
func (c *captureNotifier) Send(_ context.Context, ch domain.NotificationChannel, n Notification) error {
	c.mu.Lock()
	c.received = append(c.received, n)
	c.channels = append(c.channels, ch)
	c.mu.Unlock()
	return nil
}

func (c *captureNotifier) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.received)
}

// fakeEscalatorMeta is a test double that records AdvanceEscalationCursor calls
// and simulates the cursor increment that the real SQLite impl performs.
type fakeEscalatorMeta struct {
	mu sync.Mutex

	// Configured state
	open   []domain.Alert
	policy *domain.EscalationPolicy
	// policies holds additional non-default policies keyed by ID for
	// TestEscalator_UsesAlertPolicyID and TestEscalator_FallsBackToDefaultIfPolicyMissing.
	policies map[domain.EscalationPolicyID]*domain.EscalationPolicy
	channels map[domain.NotificationChannelID]*domain.NotificationChannel
	users    map[domain.UserID]*domain.User
	// userErr, when non-nil, is returned by GetUserByID for all lookups.
	userErr error
	// onCall maps (rotationID, offset) to the user the fake should return
	// from ResolveOnCall. Nil entry forces the "unresolvable" path.
	onCall map[string]*domain.UserID

	// Call recording
	advanceCalls    []domain.AlertID
	resolveOnCallNs int

	// timeline records every RecordTimeline call. recordErr, when set, is
	// returned from RecordTimeline (the call is still recorded).
	timeline  []recordedEntry
	recordErr error
	// rotations backs GetRotation; a missing id returns domain.ErrNotFound.
	rotations map[domain.RotationID]*domain.Rotation
}

func newFakeMeta(alerts []domain.Alert, policy *domain.EscalationPolicy, channels ...*domain.NotificationChannel) *fakeEscalatorMeta {
	f := &fakeEscalatorMeta{
		open:     alerts,
		policy:   policy,
		channels: make(map[domain.NotificationChannelID]*domain.NotificationChannel),
		users:    make(map[domain.UserID]*domain.User),
	}
	for _, ch := range channels {
		f.channels[ch.ID] = ch
	}
	return f
}

// withUsers adds user entries to the fake meta.
func (f *fakeEscalatorMeta) withUsers(users ...*domain.User) *fakeEscalatorMeta {
	for _, u := range users {
		f.users[u.ID] = u
	}
	return f
}

// withUserErr configures GetUserByID to return an error.
func (f *fakeEscalatorMeta) withUserErr(err error) *fakeEscalatorMeta {
	f.userErr = err
	return f
}

func (f *fakeEscalatorMeta) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return []domain.OrgID{"o1"}, nil
}

func (f *fakeEscalatorMeta) ListOpenAlerts(_ context.Context, _ domain.OrgID) ([]domain.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// return a copy so tests don't race on the slice
	out := make([]domain.Alert, len(f.open))
	copy(out, f.open)
	return out, nil
}

func (f *fakeEscalatorMeta) GetDefaultEscalationPolicy(_ context.Context, _ domain.OrgID) (*domain.EscalationPolicy, error) {
	return f.policy, nil
}

func (f *fakeEscalatorMeta) GetEscalationPolicy(_ context.Context, _ domain.OrgID, id domain.EscalationPolicyID) (*domain.EscalationPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.policies != nil {
		if p, ok := f.policies[id]; ok {
			return p, nil
		}
		return nil, domain.ErrNotFound
	}
	// Fallback: if no policies map, match against the single configured policy.
	if f.policy != nil && f.policy.ID == id {
		return f.policy, nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeEscalatorMeta) GetNotificationChannel(_ context.Context, _ domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch, ok := f.channels[id]
	if !ok {
		return nil, nil
	}
	return ch, nil
}

func (f *fakeEscalatorMeta) GetProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID) (*domain.Project, error) {
	return nil, nil
}

func (f *fakeEscalatorMeta) GetUserByID(_ context.Context, id domain.UserID) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.userErr != nil {
		return nil, f.userErr
	}
	u, ok := f.users[id]
	if !ok {
		return nil, nil
	}
	return u, nil
}

func (f *fakeEscalatorMeta) MarkAlertNotified(_ context.Context, _ domain.OrgID, _ domain.AlertID, _ time.Time) error {
	return nil // deprecated; not called by the new escalator
}

// ResolveOnCall returns the configured user for (rotationID, offset). When
// the test hasn't pre-loaded an entry, returns (nil, nil) — the unresolved
// path the escalator should log-and-continue on.
func (f *fakeEscalatorMeta) ResolveOnCall(_ context.Context, _ domain.OrgID, rotationID domain.RotationID, offset int, _ time.Time) (*domain.UserID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolveOnCallNs++
	key := string(rotationID) + ":" + strconv.Itoa(offset)
	if u, ok := f.onCall[key]; ok {
		return u, nil
	}
	return nil, nil
}

// withOnCall pre-loads a (rotationID, offset) → user mapping for ResolveOnCall.
func (f *fakeEscalatorMeta) withOnCall(rotationID domain.RotationID, offset int, uid domain.UserID) *fakeEscalatorMeta {
	if f.onCall == nil {
		f.onCall = make(map[string]*domain.UserID)
	}
	key := string(rotationID) + ":" + strconv.Itoa(offset)
	u := uid
	f.onCall[key] = &u
	return f
}

// AdvanceEscalationCursor records the call and simulates cursor++ + LastStageFiredAt=at
// on the first matching alert in f.open.
func (f *fakeEscalatorMeta) AdvanceEscalationCursor(_ context.Context, _ domain.OrgID, alertID domain.AlertID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.advanceCalls = append(f.advanceCalls, alertID)
	for i, a := range f.open {
		if a.ID == alertID {
			f.open[i].StageCursor++
			t := at
			f.open[i].LastStageFiredAt = &t
			break
		}
	}
	return nil
}

// advanceCallCount returns the number of AdvanceEscalationCursor calls recorded.
func (f *fakeEscalatorMeta) advanceCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.advanceCalls)
}

// helpers

func emailChannel(id domain.NotificationChannelID, addr string) *domain.NotificationChannel {
	return &domain.NotificationChannel{
		ID:     id,
		OrgID:  "o1",
		Kind:   domain.NotifyEmail,
		Config: map[string]string{"to_address": addr},
	}
}

func policyWithStages(stages ...domain.EscalationStage) *domain.EscalationPolicy {
	return &domain.EscalationPolicy{ID: "ep_1", OrgID: "o1", IsDefault: true, Stages: stages}
}

func stage(delaySec int, chIDs ...domain.NotificationChannelID) domain.EscalationStage {
	return domain.EscalationStage{DelaySeconds: delaySec, ChannelIDs: chIDs}
}

func stageUsers(delaySec int, userIDs ...domain.UserID) domain.EscalationStage {
	return domain.EscalationStage{DelaySeconds: delaySec, UserIDs: userIDs}
}

func stageMixed(delaySec int, chIDs []domain.NotificationChannelID, userIDs []domain.UserID) domain.EscalationStage {
	return domain.EscalationStage{DelaySeconds: delaySec, ChannelIDs: chIDs, UserIDs: userIDs}
}

func stageOnCall(delaySec int, targets ...domain.OnCallTarget) domain.EscalationStage {
	return domain.EscalationStage{DelaySeconds: delaySec, OnCallTargets: targets}
}

func testUser(id domain.UserID, email string) *domain.User {
	return &domain.User{ID: id, Email: email}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestEscalator_FiresStage0Immediately: stage 0 has delay=0; alert opened at now.
// After one tick, stage 0 is dispatched and cursor is advanced.
func TestEscalator_FiresStage0Immediately(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage(0, "ch_a")),
		emailChannel("ch_a", "a@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if len(cap.received) != 1 {
		t.Fatalf("expected 1 dispatch, got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("expected AdvanceEscalationCursor called once, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_RespectsStageDelay: stage 0 has delay=60s; alert opened 30s ago.
// No dispatch should happen — still inside the delay window.
func TestEscalator_RespectsStageDelay(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now.Add(-30 * time.Second), LastFiredAt: now.Add(-30 * time.Second),
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage(60, "ch_a")),
		emailChannel("ch_a", "a@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if len(cap.received) != 0 {
		t.Fatalf("expected no dispatch (under threshold), got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 0 {
		t.Fatalf("expected no cursor advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_AdvancesThroughStages: alert opened 10 min ago.
// Policy: stage 0 @ delay=0s, stage 1 @ delay=5min, stage 2 @ delay=15min.
// Tick 1 → stage 0 fires. Tick 2 → stage 1 fires. Tick 3 at 16min → stage 2 fires.
func TestEscalator_AdvancesThroughStages(t *testing.T) {
	base := time.Now().UTC()
	openedAt := base.Add(-10 * time.Minute)

	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: openedAt, LastFiredAt: openedAt,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(
			stage(0, "ch_a"),
			stage(5*60, "ch_b"),
			stage(15*60, "ch_c"),
		),
		emailChannel("ch_a", "a@x"),
		emailChannel("ch_b", "b@x"),
		emailChannel("ch_c", "c@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}

	// Tick 1 at base (10min after opened): stage 0 (delay=0) fires.
	e.tickOrg(context.Background(), "o1", base)
	if len(cap.received) != 1 {
		t.Fatalf("tick 1: expected 1 dispatch (stage 0), got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("tick 1: expected 1 advance, got %d", meta.advanceCallCount())
	}

	// Tick 2 at same time: cursor is now 1; stage 1 delay=5min, threshold=openedAt+5min.
	// now-openedAt = 10min >= 5min → fires.
	e.tickOrg(context.Background(), "o1", base)
	if len(cap.received) != 2 {
		t.Fatalf("tick 2: expected 2 total dispatches (stage 1), got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 2 {
		t.Fatalf("tick 2: expected 2 total advances, got %d", meta.advanceCallCount())
	}

	// Tick 3 at base: cursor is now 2; stage 2 delay=15min, threshold=openedAt+15min.
	// now-openedAt = 10min < 15min → does NOT fire yet.
	e.tickOrg(context.Background(), "o1", base)
	if len(cap.received) != 2 {
		t.Fatalf("tick 3 at 10min: expected still 2 dispatches, got %d", len(cap.received))
	}

	// Tick 4 at base+6min (16min after opened): stage 2 threshold=15min → fires.
	e.tickOrg(context.Background(), "o1", base.Add(6*time.Minute))
	if len(cap.received) != 3 {
		t.Fatalf("tick 4 at 16min: expected 3 total dispatches (stage 2), got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 3 {
		t.Fatalf("tick 4: expected 3 total advances, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_StopsAtLastStage: stage_cursor already equals len(stages).
// No dispatch, no advance.
func TestEscalator_StopsAtLastStage(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now.Add(-10 * time.Minute), LastFiredAt: now,
		StageCursor: 2, // out of bounds for a 2-stage policy
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage(0, "ch_a"), stage(5*60, "ch_b")),
		emailChannel("ch_a", "a@x"),
		emailChannel("ch_b", "b@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if len(cap.received) != 0 {
		t.Fatalf("cursor past last stage: expected no dispatch, got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 0 {
		t.Fatalf("cursor past last stage: expected no advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_AckedAlertSkipped: acked alert must not trigger dispatch.
func TestEscalator_AckedAlertSkipped(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusAcked,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now.Add(-1 * time.Minute), LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage(0, "ch_a")),
		emailChannel("ch_a", "a@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if len(cap.received) != 0 {
		t.Fatalf("acked alert must not page, got %d sends", len(cap.received))
	}
	if meta.advanceCallCount() != 0 {
		t.Fatalf("acked alert: expected no advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_NoStagesPolicy: empty Stages slice must not crash and must be a no-op.
func TestEscalator_NoStagesPolicy(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now.Add(-1 * time.Minute), LastFiredAt: now,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(), // no stages
		emailChannel("ch_a", "a@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}

	// Must not panic
	e.tickOrg(context.Background(), "o1", now)

	if len(cap.received) != 0 {
		t.Fatalf("no-stages policy: expected no dispatch, got %d", len(cap.received))
	}
}

// TestEscalator_StageIdempotence_CursorBased: two ticks with the same time.
// First tick fires stage 0 and advances cursor to 1. Second tick sees cursor=1
// which is out of bounds for a single-stage policy → no second dispatch.
func TestEscalator_StageIdempotence_CursorBased(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now.Add(-1 * time.Minute), LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage(0, "ch_a")),
		emailChannel("ch_a", "a@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}

	// First tick: fires and advances cursor to 1.
	e.tickOrg(context.Background(), "o1", now)
	if len(cap.received) != 1 {
		t.Fatalf("first tick: expected 1 dispatch, got %d", len(cap.received))
	}

	// Second tick: cursor is now 1, len(stages)=1 → out of bounds → no dispatch.
	e.tickOrg(context.Background(), "o1", now)
	if len(cap.received) != 1 {
		t.Fatalf("second tick: expected still 1 dispatch (cursor-based idempotence), got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("second tick: expected 1 total advance, got %d", meta.advanceCallCount())
	}
}

// ---------------------------------------------------------------------------
// Task 12: user-bound dispatch tests
// ---------------------------------------------------------------------------

// TestEscalator_DispatchesUserTargets: stage with only UserIDs (no ChannelIDs).
// Expects one Send call with the user's email as to_address and OverrideRecipient.
func TestEscalator_DispatchesUserTargets(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stageUsers(0, "u_alice")),
	).withUsers(testUser("u_alice", "alice@acme.com"))

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if cap.count() != 1 {
		t.Fatalf("expected 1 Send, got %d", cap.count())
	}
	got := cap.received[0]
	if got.OverrideRecipient != "alice@acme.com" {
		t.Errorf("OverrideRecipient=%q, want alice@acme.com", got.OverrideRecipient)
	}
	gotCh := cap.channels[0]
	if gotCh.Config["to_address"] != "alice@acme.com" {
		t.Errorf("channel to_address=%q, want alice@acme.com", gotCh.Config["to_address"])
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("expected 1 cursor advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_DispatchesOnCallTarget: stage with one OnCallTarget that the
// fake resolves to alice. Expects exactly one Send addressed to alice's email.
func TestEscalator_DispatchesOnCallTarget(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "db down",
		OpenedAt: now, LastFiredAt: now, StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stageOnCall(0, domain.OnCallTarget{RotationID: "rot_backend", Offset: 0})),
	).withUsers(testUser("u_alice", "alice@acme.com")).
		withOnCall("rot_backend", 0, "u_alice")

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if cap.count() != 1 {
		t.Fatalf("expected 1 Send, got %d", cap.count())
	}
	if cap.received[0].OverrideRecipient != "alice@acme.com" {
		t.Errorf("OverrideRecipient=%q, want alice@acme.com", cap.received[0].OverrideRecipient)
	}
	if meta.resolveOnCallNs != 1 {
		t.Errorf("ResolveOnCall called %d times, want 1", meta.resolveOnCallNs)
	}
	if meta.advanceCallCount() != 1 {
		t.Errorf("cursor advance count = %d, want 1", meta.advanceCallCount())
	}
}

// TestEscalator_OnCallUnresolvedSkipsButAdvances: ResolveOnCall returns
// (nil, nil) for an unknown rotation. The escalator must log and continue,
// the cursor must still advance, and other targets in the same stage must
// still dispatch.
func TestEscalator_OnCallUnresolvedSkipsButAdvances(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "db down",
		OpenedAt: now, LastFiredAt: now, StageCursor: 0,
	}
	// Stage has both a channel (which will fire) and an unresolvable on-call target.
	policy := policyWithStages(domain.EscalationStage{
		DelaySeconds:  0,
		ChannelIDs:    []domain.NotificationChannelID{"ch_a"},
		OnCallTargets: []domain.OnCallTarget{{RotationID: "rot_missing", Offset: 0}},
	})
	meta := newFakeMeta([]domain.Alert{alert}, policy,
		&domain.NotificationChannel{ID: "ch_a", OrgID: "o1", Name: "team email",
			Kind: domain.NotifyEmail, Config: map[string]string{"to_address": "team@acme.com"}})

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if cap.count() != 1 {
		t.Fatalf("expected 1 Send (channel only), got %d", cap.count())
	}
	if meta.advanceCallCount() != 1 {
		t.Errorf("cursor advance count = %d, want 1 (unresolvable target must not block advance)", meta.advanceCallCount())
	}
}

// TestEscalator_DispatchesMixedTargets: stage with both ChannelIDs and UserIDs.
// Expects 3 Send calls: 1 channel + 2 user-bound (channels first, then users).
func TestEscalator_DispatchesMixedTargets(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stageMixed(0,
			[]domain.NotificationChannelID{"ch_ops"},
			[]domain.UserID{"u_alice", "u_bob"},
		)),
		emailChannel("ch_ops", "ops@acme.com"),
	).withUsers(
		testUser("u_alice", "alice@acme.com"),
		testUser("u_bob", "bob@acme.com"),
	)

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if cap.count() != 3 {
		t.Fatalf("expected 3 Sends (1 channel + 2 users), got %d", cap.count())
	}

	// First send: channel-bound (OverrideRecipient empty, to_address = ops@acme.com).
	if cap.received[0].OverrideRecipient != "" {
		t.Errorf("send[0] OverrideRecipient=%q, want empty (channel-bound)", cap.received[0].OverrideRecipient)
	}
	if cap.channels[0].Config["to_address"] != "ops@acme.com" {
		t.Errorf("send[0] to_address=%q, want ops@acme.com", cap.channels[0].Config["to_address"])
	}

	// Second send: alice.
	if cap.received[1].OverrideRecipient != "alice@acme.com" {
		t.Errorf("send[1] OverrideRecipient=%q, want alice@acme.com", cap.received[1].OverrideRecipient)
	}
	if cap.channels[1].Config["to_address"] != "alice@acme.com" {
		t.Errorf("send[1] to_address=%q, want alice@acme.com", cap.channels[1].Config["to_address"])
	}

	// Third send: bob.
	if cap.received[2].OverrideRecipient != "bob@acme.com" {
		t.Errorf("send[2] OverrideRecipient=%q, want bob@acme.com", cap.received[2].OverrideRecipient)
	}
	if cap.channels[2].Config["to_address"] != "bob@acme.com" {
		t.Errorf("send[2] to_address=%q, want bob@acme.com", cap.channels[2].Config["to_address"])
	}

	if meta.advanceCallCount() != 1 {
		t.Fatalf("expected 1 cursor advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_SkipsUserWithoutEmail: user has empty email → no Send; other
// channel-bound targets still dispatch.
func TestEscalator_SkipsUserWithoutEmail(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stageMixed(0,
			[]domain.NotificationChannelID{"ch_ops"},
			[]domain.UserID{"u_noemail"},
		)),
		emailChannel("ch_ops", "ops@acme.com"),
	).withUsers(testUser("u_noemail", "")) // empty email

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	// Only 1 send: the channel-bound one. The empty-email user is skipped.
	if cap.count() != 1 {
		t.Fatalf("expected 1 Send (channel only), got %d", cap.count())
	}
	if cap.channels[0].Config["to_address"] != "ops@acme.com" {
		t.Errorf("unexpected recipient: %q", cap.channels[0].Config["to_address"])
	}
}

// TestEscalator_SkipsUserLookupFailure: GetUserByID returns an error → no Send
// for that user; other users in the stage still dispatch.
func TestEscalator_SkipsUserLookupFailure(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stageUsers(0, "u_bad")),
	).withUserErr(domain.ErrNotFound)

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	// User lookup error → no Send at all.
	if cap.count() != 0 {
		t.Fatalf("expected 0 Sends on lookup failure, got %d", cap.count())
	}
	// Cursor is still advanced (stage was "dispatched", even if it sent nothing).
	if meta.advanceCallCount() != 1 {
		t.Fatalf("expected cursor advanced once, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_StageIdempotence_LastStageFiredAtGuard: tests the defense-in-depth
// LastStageFiredAt check for cursor==0. Alert has cursor=0 but LastStageFiredAt
// is at-or-after the stage 0 threshold (crash-recovery scenario). The escalator
// must skip stage 0 even though the cursor wasn't advanced.
func TestEscalator_StageIdempotence_LastStageFiredAtGuard(t *testing.T) {
	now := time.Now().UTC()
	openedAt := now.Add(-10 * time.Minute)
	// threshold for stage 0 (delay=0) = openedAt; LastStageFiredAt = now-1min > threshold.
	firedAt := now.Add(-1 * time.Minute)

	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	alert := domain.Alert{
		ID: "al_1", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, Title: "test",
		OpenedAt: openedAt, LastFiredAt: openedAt,
		StageCursor:      0,
		LastStageFiredAt: &firedAt,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage(0, "ch_a")),
		emailChannel("ch_a", "a@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	// LastStageFiredAt (now-1min) >= threshold (openedAt = now-10min) → skip.
	if len(cap.received) != 0 {
		t.Fatalf("LastStageFiredAt guard: expected no dispatch, got %d", len(cap.received))
	}
	if meta.advanceCallCount() != 0 {
		t.Fatalf("LastStageFiredAt guard: expected no advance, got %d", meta.advanceCallCount())
	}
}

// ---------------------------------------------------------------------------
// Policy routing tests
// ---------------------------------------------------------------------------

// TestEscalator_UsesAlertPolicyID: alert has PolicyID=pol_X. pol_X has a
// different channel than the org default. Escalator must dispatch via pol_X.
func TestEscalator_UsesAlertPolicyID(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	// pol_x dispatches to ch_x; org default dispatches to ch_default.
	polX := &domain.EscalationPolicy{
		ID:    "pol_x",
		OrgID: "o1",
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{"ch_x"}},
		},
	}
	polDefault := policyWithStages(stage(0, "ch_default"))

	alert := domain.Alert{
		ID:          "al_1",
		OrgID:       "o1",
		Status:      domain.AlertStatusOpen,
		Severity:    domain.SeverityError,
		Title:       "pol_x test",
		OpenedAt:    now,
		LastFiredAt: now,
		StageCursor: 0,
		PolicyID:    "pol_x", // baked in at open time
	}

	meta := newFakeMeta(
		[]domain.Alert{alert},
		polDefault,
		emailChannel("ch_x", "x@example.com"),
		emailChannel("ch_default", "default@example.com"),
	)
	// Register pol_x in the policies map so GetEscalationPolicy finds it.
	meta.policies = map[domain.EscalationPolicyID]*domain.EscalationPolicy{
		"pol_x": polX,
	}

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if len(cap.received) != 1 {
		t.Fatalf("expected 1 dispatch, got %d", len(cap.received))
	}
	// The channel must be ch_x (pol_x), not ch_default.
	if cap.channels[0].ID != "ch_x" {
		t.Errorf("dispatched via wrong channel %q; want ch_x", cap.channels[0].ID)
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("expected 1 cursor advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_FallsBackToDefaultIfPolicyMissing: alert has a PolicyID that
// no longer exists (policy was deleted). Escalator must fall back to the org
// default and continue escalating rather than dropping the alert.
func TestEscalator_FallsBackToDefaultIfPolicyMissing(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	polDefault := policyWithStages(stage(0, "ch_default"))

	alert := domain.Alert{
		ID:          "al_1",
		OrgID:       "o1",
		Status:      domain.AlertStatusOpen,
		Severity:    domain.SeverityError,
		Title:       "deleted policy test",
		OpenedAt:    now,
		LastFiredAt: now,
		StageCursor: 0,
		PolicyID:    "pol_deleted", // points to a deleted policy
	}

	meta := newFakeMeta(
		[]domain.Alert{alert},
		polDefault,
		emailChannel("ch_default", "default@example.com"),
	)
	// pol_deleted is NOT registered → GetEscalationPolicy returns ErrNotFound.
	meta.policies = map[domain.EscalationPolicyID]*domain.EscalationPolicy{}

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	// Must dispatch via the org default (fallback), not drop the alert.
	if len(cap.received) != 1 {
		t.Fatalf("expected 1 dispatch (fallback to default), got %d", len(cap.received))
	}
	if cap.channels[0].ID != "ch_default" {
		t.Errorf("dispatched via wrong channel %q; want ch_default", cap.channels[0].ID)
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("expected 1 cursor advance, got %d", meta.advanceCallCount())
	}
}

// TestEscalator_StageMinSeverityGate: this is the "crons don't page on-call"
// promise the Monitors page section caption makes. A stage with
// MinSeverity=critical must NOT fire its channels when an alert with a lower
// severity (e.g. SeverityError from a cron-missed trigger) reaches it — but
// the cursor MUST still advance so the alert eventually exhausts the policy
// instead of looping on the gated stage.
func TestEscalator_StageMinSeverityGate(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	stage0 := stage(0, "ch_email")
	stage0.MinSeverity = domain.SeverityWarning
	stage1 := stage(0, "ch_sms")
	stage1.MinSeverity = domain.SeverityCritical

	alert := domain.Alert{
		ID: "al_cron_missed", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityError, // cron-missed severity
		Title:    "Cron monitor late",
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage0, stage1),
		emailChannel("ch_email", "ops@x"),
		emailChannel("ch_sms", "pager@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}

	// Tick 1: stage 0 fires (warning gate passes for error severity).
	e.tickOrg(context.Background(), "o1", now)
	if cap.count() != 1 {
		t.Fatalf("tick 1: expected 1 dispatch (stage 0 fires), got %d", cap.count())
	}
	if cap.channels[0].ID != "ch_email" {
		t.Errorf("tick 1: expected ch_email, got %q", cap.channels[0].ID)
	}
	if meta.advanceCallCount() != 1 {
		t.Fatalf("tick 1: expected 1 cursor advance, got %d", meta.advanceCallCount())
	}

	// Simulate the cursor having moved to 1 (the fake doesn't auto-bump it).
	meta.mu.Lock()
	meta.open[0].StageCursor = 1
	meta.mu.Unlock()

	// Tick 2: stage 1 is reached but its MinSeverity=critical gates out the
	// SeverityError alert. No new dispatch, but the cursor must still advance
	// so the alert is "done with policy" rather than stuck on stage 1.
	e.tickOrg(context.Background(), "o1", now)
	if cap.count() != 1 {
		t.Fatalf("tick 2: expected NO new dispatch (gated), got %d total", cap.count())
	}
	if meta.advanceCallCount() != 2 {
		t.Fatalf("tick 2: expected cursor to advance past the gated stage, got %d advances", meta.advanceCallCount())
	}
}

// TestEscalator_CriticalAlertNotGated: complement to the above — a critical
// alert (e.g. uptime_down) passes BOTH stages of the same policy, proving the
// gate filters on severity rank rather than blocking everything indiscriminately.
func TestEscalator_CriticalAlertNotGated(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	reg := NewRegistry(cap)

	stage0 := stage(0, "ch_email")
	stage0.MinSeverity = domain.SeverityWarning
	stage1 := stage(0, "ch_sms")
	stage1.MinSeverity = domain.SeverityCritical

	alert := domain.Alert{
		ID: "al_uptime_down", OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: domain.SeverityCritical,
		OpenedAt: now, LastFiredAt: now,
		StageCursor: 0,
	}
	meta := newFakeMeta(
		[]domain.Alert{alert},
		policyWithStages(stage0, stage1),
		emailChannel("ch_email", "ops@x"),
		emailChannel("ch_sms", "pager@x"),
	)
	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}

	e.tickOrg(context.Background(), "o1", now)
	meta.mu.Lock()
	meta.open[0].StageCursor = 1
	meta.mu.Unlock()
	e.tickOrg(context.Background(), "o1", now)

	if cap.count() != 2 {
		t.Fatalf("critical alert should fire both stages, got %d dispatches", cap.count())
	}
}

// recordedEntry is one RecordTimeline call as the fake saw it.
type recordedEntry struct {
	kind   string
	target *domain.UserID
	body   string
	at     time.Time
}

func (f *fakeEscalatorMeta) RecordTimeline(_ context.Context, _ domain.AlertID, _ domain.OrgID, kind string, _, target *domain.UserID, body string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.timeline = append(f.timeline, recordedEntry{kind: kind, target: target, body: body, at: at})
	return f.recordErr
}

func (f *fakeEscalatorMeta) GetRotation(_ context.Context, _ domain.OrgID, id domain.RotationID) (*domain.Rotation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.rotations[id]; ok {
		return r, nil
	}
	return nil, domain.ErrNotFound
}

// withRotation registers a rotation name for GetRotation.
func (f *fakeEscalatorMeta) withRotation(id domain.RotationID, name string) *fakeEscalatorMeta {
	if f.rotations == nil {
		f.rotations = make(map[domain.RotationID]*domain.Rotation)
	}
	f.rotations[id] = &domain.Rotation{ID: id, OrgID: "o1", Name: name}
	return f
}

// entries returns the recorded timeline entries of one kind, in call order.
func (f *fakeEscalatorMeta) entries(kind string) []recordedEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recordedEntry
	for _, e := range f.timeline {
		if e.kind == kind {
			out = append(out, e)
		}
	}
	return out
}
