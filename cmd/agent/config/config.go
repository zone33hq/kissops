// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package config parses KissOPS agent runtime config from env + flags.
// Env wins over default; flags win over env for testing.
package config

import (
	"errors"
	"flag"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every knob the agent honors.
type Config struct {
	IngestURL      string
	IngestToken    string
	IDPath         string
	DisableUpdates bool

	// AgentID, when set, is this host's agent id verbatim, and the IDPath file
	// is neither read nor written. For fleets whose hostnames change on every
	// deploy, where a redeploy cannot be recognised by hostname. Empty (the
	// default) keeps the persisted random id.
	AgentID string

	// DiskPath is the filesystem path used for disk + inodes sampling.
	// Default "/" — set to "/host" when running inside a container with
	// the host root bind-mounted there.
	DiskPath string

	MetricsInterval   time.Duration
	HardwareInterval  time.Duration
	InventoryInterval time.Duration

	HTTPTimeout time.Duration
}

// Load reads from env then overlays flags. Returns an error if mandatory
// fields are missing.
func Load(args []string) (Config, error) {
	cfg := Config{
		IngestURL:         envOr("KISSOPS_INGEST_URL", ""),
		IngestToken:       envOr("KISSOPS_INGEST_TOKEN", ""),
		IDPath:            envOr("KISSOPS_AGENT_ID_PATH", "/var/lib/kissops-agent/agent_id"),
		AgentID:           envOr("KISSOPS_AGENT_ID", ""),
		DisableUpdates:    envBool("KISSOPS_DISABLE_UPDATES_CHECK"),
		DiskPath:          envOr("KISSOPS_DISK_PATH", "/"),
		MetricsInterval:   envDur("KISSOPS_METRICS_INTERVAL", 60*time.Second),
		HardwareInterval:  envDur("KISSOPS_HARDWARE_INTERVAL", 5*time.Minute),
		InventoryInterval: envDur("KISSOPS_INVENTORY_INTERVAL", 12*time.Hour),
		HTTPTimeout:       envDur("KISSOPS_HTTP_TIMEOUT", 15*time.Second),
	}

	fs := flag.NewFlagSet("kissops-agent", flag.ContinueOnError)
	fs.StringVar(&cfg.IngestURL, "ingest-url", cfg.IngestURL, "base URL of the KissOPS server")
	fs.StringVar(&cfg.IngestToken, "ingest-token", cfg.IngestToken, "project ingest token")
	fs.StringVar(&cfg.IDPath, "id-path", cfg.IDPath, "path to persisted agent ID file")
	fs.StringVar(&cfg.AgentID, "agent-id", cfg.AgentID, "fixed agent ID; skips the ID file entirely")
	fs.BoolVar(&cfg.DisableUpdates, "disable-updates", cfg.DisableUpdates, "skip apt/yum update check")
	fs.StringVar(&cfg.DiskPath, "disk-path", cfg.DiskPath, "path for disk + inodes sampling")
	fs.DurationVar(&cfg.MetricsInterval, "metrics-interval", cfg.MetricsInterval, "high-frequency metrics tick")
	fs.DurationVar(&cfg.HardwareInterval, "hardware-interval", cfg.HardwareInterval, "RAID/ZFS check tick")
	fs.DurationVar(&cfg.InventoryInterval, "inventory-interval", cfg.InventoryInterval, "inventory + updates tick")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	// The "one secret" path: with neither IngestURL nor IngestToken set
	// explicitly (env or flag), derive both from KISSOPS_DSN — the same
	// <scheme>://<ingest-token>@<host>[<path-prefix>]/<dsn_id> that errors,
	// logs and ping-by-name already accept. Either explicit value wins
	// outright; this only fires when both are empty.
	if cfg.IngestURL == "" && cfg.IngestToken == "" {
		if dsn := envOr("KISSOPS_DSN", ""); dsn != "" {
			base, tok, derr := deriveFromDSN(dsn)
			if derr != nil {
				return cfg, derr
			}
			cfg.IngestURL, cfg.IngestToken = base, tok
		}
	}

	cfg.AgentID = strings.TrimSpace(cfg.AgentID)
	cfg.IngestURL = strings.TrimRight(cfg.IngestURL, "/")
	if cfg.IngestURL == "" {
		return cfg, errors.New("KISSOPS_INGEST_URL is required")
	}
	if cfg.IngestToken == "" {
		return cfg, errors.New("KISSOPS_INGEST_TOKEN is required")
	}
	return cfg, nil
}

// deriveFromDSN splits a KISSOPS_DSN into the agent's base ingest URL and
// ingest token: the token is the DSN's userinfo, and the URL is
// scheme://host plus the path with its last segment (the dsn id) stripped
// off — so "https://tok@host/prefix/42" yields ("https://host/prefix",
// "tok"). Errors never echo the raw DSN back: it carries the secret, and
// this text can end up in a startup log line.
func deriveFromDSN(dsn string) (baseURL, token string, err error) {
	u, perr := url.Parse(dsn)
	if perr != nil {
		return "", "", errors.New("KISSOPS_DSN: malformed URL")
	}
	if u.Scheme == "" || u.Host == "" {
		return "", "", errors.New("KISSOPS_DSN: missing scheme or host")
	}
	if u.User == nil || u.User.Username() == "" {
		return "", "", errors.New("KISSOPS_DSN: missing ingest token")
	}
	i := strings.LastIndex(u.Path, "/")
	if i < 0 || u.Path[i+1:] == "" {
		return "", "", errors.New("KISSOPS_DSN: missing dsn id in path")
	}
	return u.Scheme + "://" + u.Host + u.Path[:i], u.User.Username(), nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func envBool(k string) bool {
	v := strings.ToLower(os.Getenv(k))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}
func envDur(k string, d time.Duration) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	if parsed, err := time.ParseDuration(v); err == nil {
		return parsed
	}
	return d
}
