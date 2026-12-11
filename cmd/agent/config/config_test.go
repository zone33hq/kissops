// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsAndRequired(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "")
	t.Setenv("KISSOPS_INGEST_TOKEN", "")
	t.Setenv("KISSOPS_DSN", "")
	if _, err := Load(nil); err == nil || !strings.Contains(err.Error(), "KISSOPS_INGEST_URL") {
		t.Fatalf("missing url: err = %v", err)
	}
	t.Setenv("KISSOPS_INGEST_URL", "https://ops.example/")
	if _, err := Load(nil); err == nil || !strings.Contains(err.Error(), "KISSOPS_INGEST_TOKEN") {
		t.Fatalf("missing token: err = %v", err)
	}
	t.Setenv("KISSOPS_INGEST_TOKEN", "t")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IngestURL != "https://ops.example" {
		t.Errorf("trailing slash not trimmed: %q", cfg.IngestURL)
	}
	if cfg.MetricsInterval != 60*time.Second || cfg.HardwareInterval != 5*time.Minute || cfg.InventoryInterval != 12*time.Hour || cfg.HTTPTimeout != 15*time.Second {
		t.Errorf("defaults drifted: %+v", cfg)
	}
	if cfg.DiskPath != "/" || cfg.IDPath != "/var/lib/kissops-agent/agent_id" || cfg.DisableUpdates {
		t.Errorf("defaults drifted: %+v", cfg)
	}
}

func TestFlagsOverrideEnv(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "https://env.example")
	t.Setenv("KISSOPS_INGEST_TOKEN", "env-tok")
	t.Setenv("KISSOPS_METRICS_INTERVAL", "10s")
	cfg, err := Load([]string{"-ingest-url", "https://flag.example", "-metrics-interval", "5s", "-disable-updates"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IngestURL != "https://flag.example" || cfg.IngestToken != "env-tok" || cfg.MetricsInterval != 5*time.Second || !cfg.DisableUpdates {
		t.Errorf("precedence wrong: %+v", cfg)
	}
}

func TestBadDurationEnvFallsBackOrErrors(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "https://x")
	t.Setenv("KISSOPS_INGEST_TOKEN", "t")
	t.Setenv("KISSOPS_METRICS_INTERVAL", "not-a-duration")
	cfg, err := Load(nil)
	// envDur in config.go falls back to the default on an unparseable value,
	// so Load succeeds and the interval is the 60s default. Deterministic
	// either way; this pins today's behaviour.
	if err == nil && cfg.MetricsInterval != 60*time.Second {
		t.Errorf("bad duration neither errored nor fell back to default: %v", cfg.MetricsInterval)
	}
}

func TestUnknownFlagErrors(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "https://x")
	t.Setenv("KISSOPS_INGEST_TOKEN", "t")
	if _, err := Load([]string{"-bogus"}); err == nil {
		t.Fatal("unknown flag accepted")
	}
}

// TestAgentConfig_FromDSN covers the "one secret" case: the agent gets only
// KISSOPS_DSN=<scheme>://<ingest-token>@<host>[<path-prefix>]/<dsn_id> and
// derives IngestURL/IngestToken from it — token is the DSN's userinfo,
// IngestURL is scheme://host plus the path with its last segment (the dsn
// id) stripped off.
func TestAgentConfig_FromDSN(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "")
	t.Setenv("KISSOPS_INGEST_TOKEN", "")
	t.Setenv("KISSOPS_DSN", "https://tok_abc123@ops.example.com/42")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.IngestURL != "https://ops.example.com" {
		t.Errorf("IngestURL = %q, want https://ops.example.com", cfg.IngestURL)
	}
	if cfg.IngestToken != "tok_abc123" {
		t.Errorf("IngestToken = %q, want tok_abc123", cfg.IngestToken)
	}
}

// TestAgentConfig_FromDSN_PathPrefix covers a DSN whose path carries a
// prefix ahead of the dsn id (e.g. an instance reverse-proxied under a
// sub-path) — only the last path segment is the dsn id, everything before it
// belongs in IngestURL.
func TestAgentConfig_FromDSN_PathPrefix(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "")
	t.Setenv("KISSOPS_INGEST_TOKEN", "")
	t.Setenv("KISSOPS_DSN", "https://tok_abc123@ops.example.com/kissops/42")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.IngestURL != "https://ops.example.com/kissops" {
		t.Errorf("IngestURL = %q, want https://ops.example.com/kissops", cfg.IngestURL)
	}
	if cfg.IngestToken != "tok_abc123" {
		t.Errorf("IngestToken = %q, want tok_abc123", cfg.IngestToken)
	}
}

// TestAgentConfig_ExplicitURLAndTokenWin: when KISSOPS_INGEST_URL and
// KISSOPS_INGEST_TOKEN are both set, they are used as-is even if
// KISSOPS_DSN is also set — explicit config always wins over derivation.
func TestAgentConfig_ExplicitURLAndTokenWin(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "https://explicit.example")
	t.Setenv("KISSOPS_INGEST_TOKEN", "explicit-tok")
	t.Setenv("KISSOPS_DSN", "https://dsn-tok@dsn.example.com/99")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.IngestURL != "https://explicit.example" {
		t.Errorf("IngestURL = %q, want the explicit value", cfg.IngestURL)
	}
	if cfg.IngestToken != "explicit-tok" {
		t.Errorf("IngestToken = %q, want the explicit value", cfg.IngestToken)
	}
}

// TestAgentConfig_BadDSN: a malformed DSN is a config error naming
// KISSOPS_DSN, not a panic or a silently-empty IngestURL/IngestToken.
func TestAgentConfig_BadDSN(t *testing.T) {
	for name, dsn := range map[string]string{
		"no token":  "https://ops.example.com/42",
		"no dsn id": "https://tok@ops.example.com/",
		"no path":   "https://tok@ops.example.com",
		"no host":   "https://tok@/42",
		"not a url": "://not a url",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KISSOPS_INGEST_URL", "")
			t.Setenv("KISSOPS_INGEST_TOKEN", "")
			t.Setenv("KISSOPS_DSN", dsn)
			_, err := Load(nil)
			if err == nil || !strings.Contains(err.Error(), "KISSOPS_DSN") {
				t.Fatalf("dsn %q: err = %v, want an error naming KISSOPS_DSN", dsn, err)
			}
		})
	}
}

func TestAgentIDOverride(t *testing.T) {
	t.Setenv("KISSOPS_INGEST_URL", "https://x")
	t.Setenv("KISSOPS_INGEST_TOKEN", "t")
	t.Setenv("KISSOPS_AGENT_ID", "")
	cfg, err := Load(nil)
	if err != nil || cfg.AgentID != "" {
		t.Fatalf("default AgentID = %q, %v; want empty", cfg.AgentID, err)
	}
	t.Setenv("KISSOPS_AGENT_ID", " env-role ")
	if cfg, _ = Load(nil); cfg.AgentID != "env-role" {
		t.Errorf("env AgentID = %q", cfg.AgentID)
	}
	if cfg, _ = Load([]string{"-agent-id", "flag-role"}); cfg.AgentID != "flag-role" {
		t.Errorf("flag AgentID = %q, want the flag to win", cfg.AgentID)
	}
}
