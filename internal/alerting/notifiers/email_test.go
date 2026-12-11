// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"context"
	"errors"
	"net/smtp"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

func TestEmailNotifier_Send(t *testing.T) {
	var captured struct {
		addr string
		from string
		to   []string
		msg  []byte
	}
	smtpClient := notify.New(notify.SMTPConfig{
		Host: "smtp.example.com", Port: 587, From: "ops@x",
	}).WithSendMail(func(addr string, _ smtp.Auth, from string, to []string, msg []byte) error {
		captured.addr = addr
		captured.from = from
		captured.to = to
		captured.msg = msg
		return nil
	})
	e := NewEmail(smtpClient)
	err := e.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Kind: domain.NotifyEmail, Config: map[string]string{"to_address": "you@x"}},
		alerting.Notification{Title: "DB down", Summary: "5xx spike", Severity: domain.SeverityCritical, Link: "http://localhost:8080/alerts/al_1"})
	if err != nil {
		t.Fatal(err)
	}
	if captured.addr != "smtp.example.com:587" {
		t.Fatalf("addr=%s", captured.addr)
	}
	if captured.to[0] != "you@x" {
		t.Fatalf("to=%v", captured.to)
	}
	if !strings.Contains(string(captured.msg), "[critical] DB down") {
		t.Fatalf("missing subject in msg: %s", string(captured.msg))
	}
}

// An instance without SMTP cannot send a page. The notifier must say so
// (ErrNoNotifier) instead of reporting success, or the timeline claims a
// page that never went out.
func TestEmailNotifier_NoSMTPHostIsNoNotifier(t *testing.T) {
	smtpClient := notify.New(notify.SMTPConfig{}) // Host empty
	e := NewEmail(smtpClient)
	err := e.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Config: map[string]string{"to_address": "x@y"}},
		alerting.Notification{Title: "x"})
	if !errors.Is(err, alerting.ErrNoNotifier) {
		t.Fatalf("want ErrNoNotifier, got %v", err)
	}
	if !strings.Contains(err.Error(), "SMTP is not configured") {
		t.Fatalf("error should read clearly for a human, got %q", err)
	}
}

// TestEmail_OverrideRecipientWins: when OverrideRecipient is set, it takes
// precedence over channel.Config["to_address"].
func TestEmail_OverrideRecipientWins(t *testing.T) {
	var capturedTo []string
	smtpClient := notify.New(notify.SMTPConfig{
		Host: "smtp.example.com", Port: 587, From: "ops@x",
	}).WithSendMail(func(_ string, _ smtp.Auth, _ string, to []string, _ []byte) error {
		capturedTo = to
		return nil
	})
	e := NewEmail(smtpClient)
	err := e.Send(context.Background(),
		domain.NotificationChannel{
			ID:     "ch",
			Kind:   domain.NotifyEmail,
			Config: map[string]string{"to_address": "channel@x"},
		},
		alerting.Notification{
			Title:             "test",
			Severity:          domain.SeverityError,
			OverrideRecipient: "user@y",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(capturedTo) == 0 || capturedTo[0] != "user@y" {
		t.Errorf("expected recipient user@y, got %v", capturedTo)
	}
}

// TestEmail_FallsBackToChannelToAddress: empty OverrideRecipient → uses
// channel.Config["to_address"].
func TestEmail_FallsBackToChannelToAddress(t *testing.T) {
	var capturedTo []string
	smtpClient := notify.New(notify.SMTPConfig{
		Host: "smtp.example.com", Port: 587, From: "ops@x",
	}).WithSendMail(func(_ string, _ smtp.Auth, _ string, to []string, _ []byte) error {
		capturedTo = to
		return nil
	})
	e := NewEmail(smtpClient)
	err := e.Send(context.Background(),
		domain.NotificationChannel{
			ID:     "ch",
			Kind:   domain.NotifyEmail,
			Config: map[string]string{"to_address": "channel@x"},
		},
		alerting.Notification{
			Title:             "test",
			Severity:          domain.SeverityInfo,
			OverrideRecipient: "", // empty
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(capturedTo) == 0 || capturedTo[0] != "channel@x" {
		t.Errorf("expected recipient channel@x, got %v", capturedTo)
	}
}
