// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package notify exposes a thin transport-level helper for transactional email.
// Both alert delivery (internal/alerting/notifiers) and authentication flows
// (internal/auth/magic) use this so we avoid a layering inversion.
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"time"
)

// SMTPConfig holds the connection parameters for the outbound SMTP server.
type SMTPConfig struct {
	Host string
	Port int
	User string
	Pass string
	From string
}

// SendMailFunc matches net/smtp.SendMail so it can be swapped in tests.
type SendMailFunc func(addr string, a smtp.Auth, from string, to []string, msg []byte) error

// SMTP is a thin transport-level email sender.
type SMTP struct {
	cfg          SMTPConfig
	sendMail     SendMailFunc
	dialTimeout  time.Duration
	totalTimeout time.Duration
}

// New creates an SMTP sender backed by a deadline-bound client.
func New(cfg SMTPConfig) *SMTP {
	s := &SMTP{cfg: cfg, dialTimeout: 10 * time.Second, totalTimeout: 30 * time.Second}
	s.sendMail = s.send
	return s
}

// WithSendMail swaps the underlying send for tests.
func (s *SMTP) WithSendMail(fn SendMailFunc) *SMTP {
	s.sendMail = fn
	return s
}

// WithTimeouts bounds the TCP connect and the whole SMTP conversation.
// net/smtp.SendMail has neither, and a filtered port held one request for
// two minutes on 2026-09-11.
func (s *SMTP) WithTimeouts(dial, total time.Duration) *SMTP {
	s.dialTimeout, s.totalTimeout = dial, total
	return s
}

// Configured reports whether Send actually delivers (a host is set). Send
// itself stays a silent no-op without one; callers that must not claim a
// delivery (alert pages) check this first. Safe on a nil receiver.
func (s *SMTP) Configured() bool {
	return s != nil && s.cfg.Host != ""
}

// Send is a no-op when Host is empty (local-dev default).
// Body is sent as text/plain; charset=utf-8.
func (s *SMTP) Send(_ context.Context, to, subject, body string) error {
	if s.cfg.Host == "" {
		return nil
	}
	if to == "" {
		return fmt.Errorf("notify.SMTP.Send: empty recipient")
	}
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port)
	from := s.cfg.From
	if from == "" {
		from = s.cfg.User
	}
	msg := buildMIME(from, to, subject, body)
	var auth smtp.Auth
	if s.cfg.User != "" {
		auth = smtp.PlainAuth("", s.cfg.User, s.cfg.Pass, s.cfg.Host)
	}
	return s.sendMail(addr, auth, from, []string{to}, msg)
}

// send is SendMail with deadlines: dial, STARTTLS when offered, AUTH when
// offered and credentials exist, then the envelope.
func (s *SMTP) send(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
	conn, err := net.DialTimeout("tcp", addr, s.dialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(s.totalTimeout)); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if a != nil {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("smtp: server doesn't support AUTH")
		}
		if err := c.Auth(a); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// buildMIME assembles a minimal RFC-5322/MIME message for text/plain delivery.
// Headers match what the alert notifier previously emitted so existing mail
// clients see the same format.
func buildMIME(from, to, subject, body string) []byte {
	return []byte(
		"From: " + from + "\r\n" +
			"To: " + to + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"\r\n" +
			body + "\r\n",
	)
}
