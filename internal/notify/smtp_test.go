// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notify

import (
	"bufio"
	"context"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSMTPSend_NoOpWhenHostEmpty(t *testing.T) {
	called := false
	s := New(SMTPConfig{Host: ""}).WithSendMail(func(_ string, _ smtp.Auth, _ string, _ []string, _ []byte) error {
		called = true
		return nil
	})
	if err := s.Send(context.Background(), "to@x", "subject", "body"); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	if called {
		t.Fatal("sendMail should not be called when Host is empty")
	}
}

func TestSMTPSend_BuildsMIME(t *testing.T) {
	var capturedMsg []byte
	var capturedFrom string
	var capturedTo []string
	var capturedAddr string

	s := New(SMTPConfig{
		Host: "smtp.example.com",
		Port: 587,
		User: "user@example.com",
		Pass: "secret",
		From: "noreply@example.com",
	}).WithSendMail(func(addr string, _ smtp.Auth, from string, to []string, msg []byte) error {
		capturedAddr = addr
		capturedFrom = from
		capturedTo = to
		capturedMsg = msg
		return nil
	})

	err := s.Send(context.Background(), "dest@example.com", "Hello World", "This is the body.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if capturedAddr != "smtp.example.com:587" {
		t.Fatalf("addr=%s", capturedAddr)
	}
	if capturedFrom != "noreply@example.com" {
		t.Fatalf("from=%s", capturedFrom)
	}
	if len(capturedTo) != 1 || capturedTo[0] != "dest@example.com" {
		t.Fatalf("to=%v", capturedTo)
	}

	msgStr := string(capturedMsg)
	for _, want := range []string{
		"From: noreply@example.com",
		"To: dest@example.com",
		"Subject: Hello World",
		"Content-Type: text/plain; charset=utf-8",
		"This is the body.",
	} {
		if !strings.Contains(msgStr, want) {
			t.Fatalf("missing %q in message:\n%s", want, msgStr)
		}
	}
}

func TestSMTPSend_EmptyRecipientError(t *testing.T) {
	s := New(SMTPConfig{Host: "smtp.example.com", Port: 587})
	err := s.Send(context.Background(), "", "subject", "body")
	if err == nil {
		t.Fatal("expected error for empty recipient, got nil")
	}
}

func TestSMTPSend_FallsBackFromToUser(t *testing.T) {
	var capturedFrom string
	s := New(SMTPConfig{
		Host: "smtp.example.com",
		Port: 587,
		User: "user@example.com",
		Pass: "secret",
		// From intentionally empty — should fall back to User
	}).WithSendMail(func(_ string, _ smtp.Auth, from string, _ []string, _ []byte) error {
		capturedFrom = from
		return nil
	})

	if err := s.Send(context.Background(), "to@x", "sub", "body"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if capturedFrom != "user@example.com" {
		t.Fatalf("expected From fallback to User, got %s", capturedFrom)
	}
}

func TestSendGivesUpOnSilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // accept and say nothing
		}
	}()
	host, portS, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portS)
	s := New(SMTPConfig{Host: host, Port: port, From: "a@b.test"}).WithTimeouts(500*time.Millisecond, time.Second)
	start := time.Now()
	err = s.Send(context.Background(), "x@y.test", "s", "b")
	if err == nil {
		t.Fatal("Send succeeded against a silent server")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Send took %v, want under 3s", d)
	}
}

func TestSendRejectsServerWithoutAUTH(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		w := bufio.NewWriter(c)
		r := bufio.NewReader(c)
		_, _ = w.WriteString("220 hi\r\n")
		w.Flush()
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(line, "EHLO") {
			_, _ = w.WriteString("250-x\r\n250 8BITMIME\r\n")
			w.Flush()
		}
	}()
	host, portS, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portS)
	s := New(SMTPConfig{Host: host, Port: port, User: "u", Pass: "p", From: "a@b.test"})
	err = s.Send(context.Background(), "x@y.test", "s", "b")
	if err == nil {
		t.Fatal("Send succeeded against server without AUTH")
	}
	if !strings.Contains(err.Error(), "doesn't support AUTH") {
		t.Fatalf("expected 'doesn't support AUTH', got %v", err)
	}
}

func TestSMTPConfigured(t *testing.T) {
	var nilSMTP *SMTP
	if nilSMTP.Configured() {
		t.Error("nil SMTP must not be configured")
	}
	if New(SMTPConfig{}).Configured() {
		t.Error("empty host must not be configured")
	}
	if !New(SMTPConfig{Host: "smtp.example.com", Port: 587}).Configured() {
		t.Error("host set must be configured")
	}
}
