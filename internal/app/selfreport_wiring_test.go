// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestBuildWithMalformedSelfDSN is review focus 5's first half: a bad
// KISSOPS_SELF_DSN must not fail Build, must leave Container.SelfReport nil,
// and the warning it logs must never contain the DSN (it carries a token the
// support bundle treats as a secret — see allowlist.go's ClassSecret entry).
func TestBuildWithMalformedSelfDSN(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
		// No token in the userinfo: selfreport.ParseDSN refuses this.
		SelfDSN: "https://host/3",
	}
	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	t.Cleanup(func() { c.Close() })

	if c.SelfReport != nil {
		t.Fatal("SelfReport should be nil when KISSOPS_SELF_DSN is unusable")
	}
	out := buf.String()
	if !strings.Contains(out, "KISSOPS_SELF_DSN unusable") {
		t.Fatalf("expected a warning about the unusable DSN, got:\n%s", out)
	}
	if strings.Contains(out, cfg.SelfDSN) {
		t.Fatalf("warning must never contain the DSN itself:\n%s", out)
	}
}

// TestBuildWithValidSelfDSN is review focus 5's second half: a valid DSN
// gives a non-nil Container.SelfReport.
func TestBuildWithValidSelfDSN(t *testing.T) {
	ctx := context.Background()
	cfg := Config{
		DeployMode:                "self_hosted",
		HTTPAddr:                  ":0",
		SQLitePath:                ":memory:",
		CookieSecret:              []byte("01234567890123456789012345678901"),
		InitAdminEmail:            "admin@example.com",
		InitAdminPass:             "test-pass-12345",
		SessionDays:               1,
		EndpointPerfFlushInterval: 30 * time.Second,
		SelfDSN:                   "https://tok@kissops.example/3",
	}
	c, err := Build(ctx, cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	t.Cleanup(func() { c.Close() })

	if c.SelfReport == nil {
		t.Fatal("SelfReport should be non-nil with a valid KISSOPS_SELF_DSN")
	}
}
