// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Notification is the rendered, channel-agnostic payload.
type Notification struct {
	AlertID  domain.AlertID
	Severity domain.AlertSeverity
	Title    string
	Summary  string
	Link     string // deep link into the UI

	// Project, Host, FiredAt are best-effort context fields used by the
	// templated webhook notifier. May be empty / zero when the alert is not
	// tied to a project or host. Other notifiers ignore them.
	Project string
	Host    string
	FiredAt time.Time

	// OverrideRecipient, when non-empty, replaces channel.Config["to_address"]
	// for the email notifier. Used by Task 12's user-target dispatch so that
	// each user-bound stage target sends to that user's email, without
	// requiring a new NotificationChannel row per user.
	OverrideRecipient string
}

type Notifier interface {
	Kind() domain.NotificationKind
	Send(ctx context.Context, ch domain.NotificationChannel, n Notification) error
}

// ErrNoNotifier is returned by Registry.Send when the channel's kind has no
// registered notifier. SMS and voice register only when their provider
// credentials are configured, so this is a real state on self-hosted
// instances, not a programming error.
var ErrNoNotifier = errors.New("no notifier registered for this kind")

// Registry holds one Notifier per kind. An unknown kind is reported as
// ErrNoNotifier so the caller can say the page did not go out; it never
// panics, so a misconfigured channel can't crash the escalator.
type Registry struct {
	byKind map[domain.NotificationKind]Notifier
}

func NewRegistry(notifiers ...Notifier) *Registry {
	r := &Registry{byKind: map[domain.NotificationKind]Notifier{}}
	for _, n := range notifiers {
		r.byKind[n.Kind()] = n
	}
	return r
}

func (r *Registry) Send(ctx context.Context, ch domain.NotificationChannel, n Notification) error {
	notif, ok := r.byKind[ch.Kind]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoNotifier, ch.Kind)
	}
	return notif.Send(ctx, ch, n)
}
