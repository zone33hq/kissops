// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"context"
	"fmt"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

// Email implements alerting.Notifier for SMTP delivery.
type Email struct {
	smtp *notify.SMTP
}

// NewEmail creates an Email notifier backed by the given *notify.SMTP transport.
func NewEmail(smtp *notify.SMTP) *Email {
	return &Email{smtp: smtp}
}

func (e *Email) Kind() domain.NotificationKind { return domain.NotifyEmail }

func (e *Email) Send(ctx context.Context, ch domain.NotificationChannel, n alerting.Notification) error {
	// OverrideRecipient wins when set (user-bound stage target); fall back to
	// the channel's to_address for ordinary channel-bound dispatch.
	to := n.OverrideRecipient
	if to == "" {
		to = ch.Config["to_address"]
	}
	if to == "" {
		return fmt.Errorf("email: no recipient (no OverrideRecipient and no to_address in channel %s)", ch.ID)
	}
	// SMTP.Send is a silent no-op without a host (invitations and local dev
	// rely on that). For a page that would read as success, and the timeline
	// would claim a page that was never sent, so report it as unsendable.
	if !e.smtp.Configured() {
		return fmt.Errorf("email: SMTP is not configured on this instance: %w", alerting.ErrNoNotifier)
	}
	subject := fmt.Sprintf("[%s] %s", n.Severity, n.Title)
	body := n.Summary + "\n\n" + n.Link
	return e.smtp.Send(ctx, to, subject, body)
}
