// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// failingNotifier answers for kind email and fails every send with err.
type failingNotifier struct{ err error }

func (failingNotifier) Kind() domain.NotificationKind { return domain.NotifyEmail }
func (f failingNotifier) Send(context.Context, domain.NotificationChannel, Notification) error {
	return f.err
}

func logTestAlert(id domain.AlertID, sev domain.AlertSeverity, now time.Time) domain.Alert {
	return domain.Alert{
		ID: id, OrgID: "o1", Status: domain.AlertStatusOpen,
		Severity: sev, Title: "db down",
		OpenedAt: now, LastFiredAt: now, StageCursor: 0,
	}
}

func logTestChannel(id domain.NotificationChannelID, kind domain.NotificationKind, name string) *domain.NotificationChannel {
	return &domain.NotificationChannel{ID: id, OrgID: "o1", Name: name, Kind: kind,
		Config: map[string]string{"to_address": "team@acme.com"}}
}

// A stage with a channel, a named user and an on-call slot writes three
// entries: one per target, each stamped with the tick's clock.
func TestEscalator_RecordsOneEntryPerTarget(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC) // far from the wall clock
	cap := &captureNotifier{}
	policy := policyWithStages(domain.EscalationStage{
		ChannelIDs:    []domain.NotificationChannelID{"ch_team"},
		UserIDs:       []domain.UserID{"u_bob"},
		OnCallTargets: []domain.OnCallTarget{{RotationID: "rot_backend", Offset: 0}},
	})
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)}, policy,
		logTestChannel("ch_team", domain.NotifyEmail, "team email")).
		withUsers(testUser("u_bob", "bob@acme.com"), testUser("u_alice", "alice@acme.com")).
		withOnCall("rot_backend", 0, "u_alice").
		withRotation("rot_backend", "primary")

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(cap), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	got := meta.entries(domain.TimelineKindNotified)
	want := []struct {
		body   string
		target string
	}{
		{"stage 1 · email · team email", ""},
		{"stage 1 · email", "u_bob"},
		{"stage 1 · email · on-call primary", "u_alice"},
	}
	if len(got) != len(want) {
		t.Fatalf("notified entries = %d, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].body != w.body {
			t.Errorf("entry %d body = %q, want %q", i, got[i].body, w.body)
		}
		target := ""
		if got[i].target != nil {
			target = string(*got[i].target)
		}
		if target != w.target {
			t.Errorf("entry %d target = %q, want %q", i, target, w.target)
		}
		if !got[i].at.Equal(now) {
			t.Errorf("entry %d at = %v, want the tick clock %v", i, got[i].at, now)
		}
		if strings.Contains(got[i].body, "@") {
			t.Errorf("entry %d body %q carries an address", i, got[i].body)
		}
	}
	if n := len(meta.entries(domain.TimelineKindNotifyFailed)); n != 0 {
		t.Errorf("notify_failed entries = %d, want 0", n)
	}
}

// An on-call slot at a non-zero offset says so, and a rotation that no
// longer exists still produces a readable label.
func TestEscalator_OnCallLabels(t *testing.T) {
	now := time.Now().UTC()
	policy := policyWithStages(stageOnCall(0,
		domain.OnCallTarget{RotationID: "rot_backend", Offset: 1},
		domain.OnCallTarget{RotationID: "rot_gone", Offset: 0},
	))
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)}, policy).
		withUsers(testUser("u_alice", "alice@acme.com")).
		withOnCall("rot_backend", 1, "u_alice").
		withOnCall("rot_gone", 0, "u_alice").
		withRotation("rot_backend", "primary")

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(&captureNotifier{}), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	got := meta.entries(domain.TimelineKindNotified)
	if len(got) != 2 {
		t.Fatalf("notified entries = %d, want 2: %+v", len(got), got)
	}
	if got[0].body != "stage 1 · email · on-call primary +1" {
		t.Errorf("offset label = %q", got[0].body)
	}
	if got[1].body != "stage 1 · email · on-call" {
		t.Errorf("missing-rotation label = %q", got[1].body)
	}
}

func TestEscalator_RecordsSendFailure(t *testing.T) {
	now := time.Now().UTC()
	reg := NewRegistry(failingNotifier{err: fmt.Errorf("webhook channel ch_team: HTTP 503")})
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)},
		policyWithStages(stage(0, "ch_team")),
		logTestChannel("ch_team", domain.NotifyEmail, "team email"))

	e := &Escalator{Meta: meta, Notifiers: reg, BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	failed := meta.entries(domain.TimelineKindNotifyFailed)
	if len(failed) != 1 || failed[0].body != "stage 1 · email · team email · HTTP 503" {
		t.Fatalf("notify_failed = %+v, want one entry \"stage 1 · email · team email · HTTP 503\"", failed)
	}
	if n := len(meta.entries(domain.TimelineKindNotified)); n != 0 {
		t.Errorf("notified entries = %d, want 0 after a failed send", n)
	}
	if meta.advanceCallCount() != 1 {
		t.Errorf("cursor advances = %d, want 1 (a failed send must not stall escalation)", meta.advanceCallCount())
	}
}

// An SMS channel with no SMS notifier registered is a failure, not a page.
func TestEscalator_UnregisteredKindIsAFailure(t *testing.T) {
	now := time.Now().UTC()
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)},
		policyWithStages(stage(0, "ch_sms")),
		logTestChannel("ch_sms", domain.NotifySMS, "pager"))

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(&captureNotifier{}), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	failed := meta.entries(domain.TimelineKindNotifyFailed)
	want := "stage 1 · sms · pager · no notifier configured on this instance"
	if len(failed) != 1 || failed[0].body != want {
		t.Fatalf("notify_failed = %+v, want one entry %q", failed, want)
	}
	if n := len(meta.entries(domain.TimelineKindNotified)); n != 0 {
		t.Errorf("notified entries = %d, want 0", n)
	}
}

// The fake returns (nil, nil) for an unknown channel; the real store returns
// ErrNotFound. Either way: one failure entry, no panic, other targets served.
func TestEscalator_MissingChannelIsRecordedNotPanicked(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)},
		policyWithStages(stage(0, "ch_gone", "ch_team")),
		logTestChannel("ch_team", domain.NotifyEmail, "team email"))

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(cap), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	failed := meta.entries(domain.TimelineKindNotifyFailed)
	if len(failed) != 1 || failed[0].body != "stage 1 · channel not found" {
		t.Fatalf("notify_failed = %+v, want one entry \"stage 1 · channel not found\"", failed)
	}
	if cap.count() != 1 {
		t.Errorf("sends = %d, want 1 (the existing channel must still be paged)", cap.count())
	}
}

func TestEscalator_UnresolvedTargetsAreRecorded(t *testing.T) {
	now := time.Now().UTC()
	policy := policyWithStages(domain.EscalationStage{
		UserIDs:       []domain.UserID{"u_ghost", "u_noemail"},
		OnCallTargets: []domain.OnCallTarget{{RotationID: "rot_empty", Offset: 0}},
	})
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)}, policy).
		withUsers(testUser("u_noemail", "")).
		withRotation("rot_empty", "weekend")

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(&captureNotifier{}), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	failed := meta.entries(domain.TimelineKindNotifyFailed)
	want := []string{
		"stage 1 · email · user not found",
		"stage 1 · email · user has no email",
		"stage 1 · email · on-call weekend · no one on call",
	}
	if len(failed) != len(want) {
		t.Fatalf("notify_failed entries = %d, want %d: %+v", len(failed), len(want), failed)
	}
	for i, w := range want {
		if failed[i].body != w {
			t.Errorf("entry %d = %q, want %q", i, failed[i].body, w)
		}
	}
	// The user who exists but has no email is still named as the target.
	if failed[1].target == nil || *failed[1].target != "u_noemail" {
		t.Errorf("no-email entry target = %v, want u_noemail", failed[1].target)
	}
}

func TestEscalator_SeverityGateIsRecorded(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	gated := stage(0, "ch_team")
	gated.MinSeverity = domain.SeverityCritical
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)},
		policyWithStages(gated),
		logTestChannel("ch_team", domain.NotifyEmail, "team email"))

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(cap), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	skipped := meta.entries(domain.TimelineKindStageSkipped)
	want := fmt.Sprintf("stage 1 · severity %s below %s", domain.SeverityError, domain.SeverityCritical)
	if len(skipped) != 1 || skipped[0].body != want {
		t.Fatalf("stage_skipped = %+v, want one entry %q", skipped, want)
	}
	if cap.count() != 0 || len(meta.entries(domain.TimelineKindNotified)) != 0 {
		t.Errorf("a gated stage sent or recorded a notification")
	}
}

// The log is a record of delivery, never a condition for it.
func TestEscalator_RecordFailureDoesNotStopDelivery(t *testing.T) {
	now := time.Now().UTC()
	cap := &captureNotifier{}
	meta := newFakeMeta([]domain.Alert{logTestAlert("al_1", domain.SeverityError, now)},
		policyWithStages(stage(0, "ch_a", "ch_b")),
		logTestChannel("ch_a", domain.NotifyEmail, "a"),
		logTestChannel("ch_b", domain.NotifyEmail, "b"))
	meta.recordErr = errors.New("disk full")

	e := &Escalator{Meta: meta, Notifiers: NewRegistry(cap), BaseURL: "http://localhost"}
	e.tickOrg(context.Background(), "o1", now)

	if cap.count() != 2 {
		t.Errorf("sends = %d, want 2 despite the timeline write failing", cap.count())
	}
	if meta.advanceCallCount() != 1 {
		t.Errorf("cursor advances = %d, want 1", meta.advanceCallCount())
	}
}

// failureReason is an allow-list. Whatever the provider said, only one of a
// handful of fixed strings may reach the timeline.
func TestFailureReason(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"no notifier", fmt.Errorf("%w: sms", ErrNoNotifier), "no notifier configured on this instance"},
		{"deadline", fmt.Errorf("webhook channel ch_1: %w", context.DeadlineExceeded), "timeout"},
		{"refused", fmt.Errorf("webhook channel ch_1: %w", syscall.ECONNREFUSED), "connection refused"},
		{"http status", errors.New("ovh sms: HTTP 503: {\"message\":\"quota for +33612345678 exceeded\"}"), "HTTP 503"},
		{"url error", &url.Error{Op: "Post", URL: "https://ntfy.sh/secret-topic", Err: errors.New("tls: bad certificate")}, "send failed, see server log"},
		{"phone", errors.New(`sms channel ch_1: invalid phone "+33612345678" (want E.164 e.g. +33612345678)`), "send failed, see server log"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := failureReason(c.err)
			if got != c.want {
				t.Errorf("failureReason = %q, want %q", got, c.want)
			}
			for _, leak := range []string{"secret-topic", "ntfy.sh", "+336", "quota"} {
				if strings.Contains(got, leak) {
					t.Errorf("failureReason %q leaks %q", got, leak)
				}
			}
		})
	}
}
