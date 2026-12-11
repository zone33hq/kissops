// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"errors"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// An SMS channel on an instance with no OVH credentials has no notifier
// registered. Send used to return nil for it, which reads as "delivered".
func TestRegistrySend_UnregisteredKindIsAnError(t *testing.T) {
	reg := NewRegistry(&captureNotifier{}) // email only
	ch := domain.NotificationChannel{ID: "ch_sms", OrgID: "o1", Kind: domain.NotifySMS}

	err := reg.Send(context.Background(), ch, Notification{AlertID: "al_1"})

	if !errors.Is(err, ErrNoNotifier) {
		t.Fatalf("Send to unregistered kind: err = %v, want ErrNoNotifier", err)
	}
}

func TestRegistrySend_RegisteredKindStillDelivers(t *testing.T) {
	cap := &captureNotifier{}
	reg := NewRegistry(cap)
	ch := domain.NotificationChannel{ID: "ch_a", OrgID: "o1", Kind: domain.NotifyEmail}

	if err := reg.Send(context.Background(), ch, Notification{AlertID: "al_1"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if cap.count() != 1 {
		t.Fatalf("notifier received %d sends, want 1", cap.count())
	}
}
