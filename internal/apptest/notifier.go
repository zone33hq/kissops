// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

import (
	"context"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
)

// Sent is one recorded notifier dispatch.
type Sent struct {
	Channel domain.NotificationChannel
	N       alerting.Notification
	At      time.Time // a.Clock.Now() at Send
}

// RecordingNotifier is the fixture's stand-in for every real alerting.Notifier.
// App.New registers it under both kind "webhook" (domain.NotifyWebhook), so
// the seeded channel — and any escalation stage that targets it — resolves
// to this recorder, and kind "email" (domain.NotifyEmail, via the emailNotifier
// adapter below), so the escalator's per-user/on-call delivery path resolves
// to it too. Either way it records the dispatch instead of making a network
// call.
type RecordingNotifier struct {
	clock *Clock

	mu   sync.Mutex
	sent []Sent
}

// Kind satisfies alerting.Notifier.
func (r *RecordingNotifier) Kind() domain.NotificationKind { return domain.NotifyWebhook }

// Send satisfies alerting.Notifier: it records the dispatch instead of
// delivering it anywhere.
func (r *RecordingNotifier) Send(_ context.Context, ch domain.NotificationChannel, n alerting.Notification) error {
	at := time.Now().UTC()
	if r.clock != nil {
		at = r.clock.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, Sent{Channel: ch, N: n, At: at})
	return nil
}

// emailNotifier adapts RecordingNotifier to the registry's other slot: the
// escalator's per-user delivery path (deliverToUser) builds a stack-local
// domain.NotificationChannel with Kind domain.NotifyEmail for every UserIDs/
// OnCallTargets dispatch (see channelForUser in escalator.go), which never
// matches the recorder's own Kind() (NotifyWebhook). Wrapping it here so
// App.New can register the same sink under both kinds — user- and on-call-
// targeted deliveries land in Sent() exactly like channel-targeted ones.
type emailNotifier struct{ *RecordingNotifier }

func (emailNotifier) Kind() domain.NotificationKind { return domain.NotifyEmail }

// Sent returns a snapshot of every recorded dispatch, oldest first.
func (r *RecordingNotifier) Sent() []Sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Sent, len(r.sent))
	copy(out, r.sent)
	return out
}

// Reset clears every recorded dispatch.
func (r *RecordingNotifier) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = nil
}
