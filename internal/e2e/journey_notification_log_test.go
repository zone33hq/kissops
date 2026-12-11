// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// TestJourneyNotificationLog: after the escalator pages a channel and a named
// user, the alert's Activity says so, on both dialects.
func TestJourneyNotificationLog(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		adm := a.Admin()
		orgCtx := a.OrgCtx(s.OrgID)

		// The seed policy has one stage targeting the seeded webhook channel
		// (named "recorder"). Add a second user as a named user on the same
		// stage; the admin is the logged-in user, so their email is on every
		// page and would prove nothing.
		const bEmail = "notif-log-b@example.com"
		uidB := a.CreateUser(bEmail, "notif-log-pass-B1", domain.RoleResponder)
		pol, err := a.C.Meta.GetEscalationPolicy(orgCtx, s.OrgID, s.PolicyID)
		if err != nil {
			t.Fatalf("GetEscalationPolicy: %v", err)
		}
		pol.Stages = []domain.EscalationStage{{
			DelaySeconds: 0,
			ChannelIDs:   []domain.NotificationChannelID{s.ChannelID},
			UserIDs:      []domain.UserID{uidB},
		}}
		if err := a.C.Meta.UpsertEscalationPolicy(orgCtx, pol); err != nil {
			t.Fatalf("UpsertEscalationPolicy: %v", err)
		}

		const title = "Notification Log Alert"
		token := escalationRoutingKeyToken(t, adm, s.ProjectID)
		escalationOpenAlert(t, a, token, "notif-log-1", title)
		escalationAlignClock(t, a, s.OrgID, s.ProjectID, "notif-log-1")

		list := adm.Get("/alerts?status=open&scope=global").MustOK()
		href := escalationAlertHref(t, list.Body, title)

		// The email also sits in the assignee dropdown, so match the log line.
		const notifiedB = "notified</span> " + bEmail

		// Before the escalator runs, nothing claims a page went out.
		adm.Get(href).MustOK().NotContains("notified", notifiedB)

		a.TickEscalator()

		adm.Get(href).MustOK().Contains(
			"notified",
			"stage 1 · webhook · recorder",
			notifiedB, // the named user, resolved from target_user_id
			"stage 1 · email",
		).NotContains("notify failed")
	})
}
