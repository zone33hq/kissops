// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"slices"
	"strings"
	"testing"
)

// A SaaS instance is the only topology where the tenant boundary is load-
// bearing, and under Postgres that boundary is row-level security. RLS applies
// to a role that is neither the table owner nor BYPASSRLS — so an install that
// points both pools at the same role has the policies switched off in every way
// that matters, while looking configured.
//
// .env.example says so in prose. Prose does not stop a deploy; this does.
func TestLoadConfig_SaaSRequiresTwoPostgresRoles(t *testing.T) {
	const (
		appURL   = "postgres://kissops_app:apppw@postgres:5432/kissops?sslmode=disable"
		adminURL = "postgres://kissops:ownerpw@postgres:5432/kissops?sslmode=disable"
		// Same role as adminURL, spelled differently. Comparing whole strings
		// would let this through; comparing roles does not.
		adminURLAlt = "postgres://kissops:ownerpw@127.0.0.1:5432/kissops?sslmode=require&application_name=x"
	)

	cases := []struct {
		name       string
		deployMode string
		backend    string
		pgURL      string
		pgAdminURL string
		wantErr    string // substring; empty means the config must load
	}{
		{
			name:       "saas on sqlite is refused",
			deployMode: "saas",
			backend:    "sqlite",
			wantErr:    "KISSOPS_BACKEND=postgres",
		},
		{
			name:       "saas on postgres without an admin url is refused",
			deployMode: "saas",
			backend:    "postgres",
			pgURL:      appURL,
			pgAdminURL: "",
			wantErr:    "KISSOPS_PG_ADMIN_URL",
		},
		{
			name:       "saas with both urls on the same role is refused",
			deployMode: "saas",
			backend:    "postgres",
			pgURL:      adminURL,
			pgAdminURL: adminURL,
			wantErr:    "KISSOPS_PG_ADMIN_URL",
		},
		{
			name:       "saas with the same role spelled two ways is refused",
			deployMode: "saas",
			backend:    "postgres",
			pgURL:      adminURL,
			pgAdminURL: adminURLAlt,
			wantErr:    "KISSOPS_PG_ADMIN_URL",
		},
		{
			name:       "saas with two distinct roles loads",
			deployMode: "saas",
			backend:    "postgres",
			pgURL:      appURL,
			pgAdminURL: adminURL,
		},
		{
			// A paid on-prem install is single-tenant: one role is a
			// legitimate choice and stays allowed.
			name:       "self_hosted on postgres with one role loads",
			deployMode: "self_hosted",
			backend:    "postgres",
			pgURL:      adminURL,
			pgAdminURL: "",
		},
		{
			name:       "self_hosted on sqlite loads",
			deployMode: "self_hosted",
			backend:    "sqlite",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Set every variable the guard reads, so a value in the
			// developer's own shell cannot change the result.
			t.Setenv("DEPLOY_MODE", tc.deployMode)
			t.Setenv("KISSOPS_BACKEND", tc.backend)
			t.Setenv("KISSOPS_PG_URL", tc.pgURL)
			t.Setenv("KISSOPS_PG_ADMIN_URL", tc.pgAdminURL)
			t.Setenv("COOKIE_SECRET", strings.Repeat("k", 32))

			_, err := LoadConfig()

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadConfig() = %v, want no error", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("LoadConfig() = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadConfig() = %q, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestOutboundAllowPrivateDefaultsFromDeployMode(t *testing.T) {
	t.Setenv("COOKIE_SECRET", "01234567890123456789012345678901")
	t.Setenv("KISSOPS_OUTBOUND_ALLOW_PRIVATE", "")

	t.Setenv("DEPLOY_MODE", "self_hosted")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OutboundAllowPrivate {
		t.Fatal("self_hosted should allow private destinations by default")
	}

	t.Setenv("DEPLOY_MODE", "saas")
	t.Setenv("KISSOPS_BACKEND", "postgres")
	t.Setenv("KISSOPS_PG_URL", "postgres://app@db/x")
	t.Setenv("KISSOPS_PG_ADMIN_URL", "postgres://admin@db/x")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OutboundAllowPrivate {
		t.Fatal("saas should block private destinations by default")
	}

	t.Setenv("KISSOPS_OUTBOUND_ALLOW_PRIVATE", "true")
	cfg, _ = LoadConfig()
	if !cfg.OutboundAllowPrivate {
		t.Fatal("explicit true should override the saas default")
	}
}

// TestLoadConfig_SessionDaysClamp pins Important-3 of the final fix wave:
// SESSION_DAYS=0 (or negative) would, with expiry enforcement, expire every
// session on its very next request. The clamp must raise a too-low value to
// 1 without ever lowering a valid one.
func TestLoadConfig_SessionDaysClamp(t *testing.T) {
	cases := []struct {
		name string
		env  string // unset when empty
		want int
	}{
		{"zero clamps to one", "0", 1},
		{"negative clamps to one", "-5", 1},
		{"unset keeps the 14-day default", "", 14},
		{"a valid value passes through unchanged", "30", 30},
		{"one is already the floor", "1", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("COOKIE_SECRET", strings.Repeat("k", 32))
			if tc.env != "" {
				t.Setenv("SESSION_DAYS", tc.env)
			}
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig() = %v, want no error", err)
			}
			if cfg.SessionDays != tc.want {
				t.Fatalf("SessionDays = %d, want %d", cfg.SessionDays, tc.want)
			}
		})
	}
}

func TestPGRole(t *testing.T) {
	cases := []struct {
		name string
		url  string
		want string
	}{
		{"role and password", "postgres://kissops_app:pw@host:5432/db", "kissops_app"},
		{"role without password", "postgres://kissops@host:5432/db", "kissops"},
		{"no userinfo", "postgres://host:5432/db", ""},
		{"empty", "", ""},
		// Unparseable input must not resolve to a role: an empty string
		// compares equal to another empty string, so the guard refuses rather
		// than waving a malformed pair through.
		{"garbage", "://:::", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pgRole(tc.url); got != tc.want {
				t.Fatalf("pgRole(%q) = %q, want %q", tc.url, got, tc.want)
			}
		})
	}
}

func TestParseEmailList(t *testing.T) {
	got := parseEmailList(" Jo@X.fr , ops@kissops.example,,")
	want := []string{"jo@x.fr", "ops@kissops.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseEmailList = %q, want %q", got, want)
	}
	if got := parseEmailList(""); got != nil {
		t.Fatalf("parseEmailList(\"\") = %q, want nil", got)
	}
}

func TestLoadConfigReadsInstanceAdmins(t *testing.T) {
	t.Setenv("KISSOPS_INSTANCE_ADMINS", "Jo@X.fr")
	t.Setenv("COOKIE_SECRET", "01234567890123456789012345678901")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !slices.Equal(cfg.InstanceAdmins, []string{"jo@x.fr"}) {
		t.Fatalf("InstanceAdmins = %q, want [jo@x.fr]", cfg.InstanceAdmins)
	}
}

func TestLoadConfigReadsSelfDSN(t *testing.T) {
	t.Setenv("COOKIE_SECRET", strings.Repeat("k", 32))
	t.Setenv("KISSOPS_SELF_DSN", "https://tok@kissops.example/3")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SelfDSN != "https://tok@kissops.example/3" {
		t.Fatalf("SelfDSN = %q", cfg.SelfDSN)
	}
}

// Review focus 4.
func TestLogFormatFromEnv(t *testing.T) {
	for _, tc := range []struct {
		val      string
		wantJSON bool
		wantWarn bool
	}{
		{"", false, false},
		{"text", false, false},
		{"json", true, false},
		{"JSON", true, false},
		{"yaml", false, true},
	} {
		t.Setenv("KISSOPS_LOG_FORMAT", tc.val)
		gotJSON, warn := LogFormatFromEnv()
		if gotJSON != tc.wantJSON || (warn != "") != tc.wantWarn {
			t.Errorf("%q: json=%v warn=%q, want json=%v warn=%v", tc.val, gotJSON, warn, tc.wantJSON, tc.wantWarn)
		}
	}
}

// TestOutboundProxyConfig covers how KISSOPS_OUTBOUND_PROXY and
// KISSOPS_OUTBOUND_NO_PROXY are parsed and validated, and that saas refuses a
// proxy.
func TestOutboundProxyConfig(t *testing.T) {
	t.Setenv("COOKIE_SECRET", "01234567890123456789012345678901")
	t.Setenv("DEPLOY_MODE", "self_hosted")
	t.Setenv("KISSOPS_OUTBOUND_NO_PROXY", "")

	t.Setenv("KISSOPS_OUTBOUND_PROXY", "")
	cfg, err := LoadConfig()
	if err != nil || cfg.OutboundProxy != nil || cfg.OutboundPolicy().FixedTransport() != nil {
		t.Fatalf("unset: proxy %v err %v", cfg.OutboundProxy, err)
	}

	t.Setenv("KISSOPS_OUTBOUND_PROXY", "http://kiss:s3cr3t@10.0.0.1:3128")
	t.Setenv("KISSOPS_OUTBOUND_NO_PROXY", ".lan, 192.168.0.0/16")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.OutboundPolicy()
	if p.Proxy == nil || p.Proxy.Host != "10.0.0.1:3128" || !p.Proxied("zone33.fr") || p.Proxied("nas.lan") || p.Proxied("192.168.1.2") {
		t.Fatalf("policy %+v", p)
	}

	for _, bad := range []string{"10.0.0.1:3128", "socks5://10.0.0.1:1080", "http://10.0.0.1", "http://10.0.0.1:3128/path", "http://:3128", "http://10.0.0.1:99999", "http://h:1?x=1"} {
		t.Setenv("KISSOPS_OUTBOUND_PROXY", bad)
		_, err := LoadConfig()
		if err == nil || err.Error() != "KISSOPS_OUTBOUND_PROXY must be http(s)://host:port" {
			t.Errorf("%q: err = %v", bad, err)
		}
	}

	t.Setenv("KISSOPS_OUTBOUND_PROXY", "https://proxy.lan:3129/")
	t.Setenv("KISSOPS_OUTBOUND_NO_PROXY", "host:22")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "KISSOPS_OUTBOUND_NO_PROXY") {
		t.Fatalf("bad no-proxy entry: err = %v", err)
	}

	t.Setenv("KISSOPS_OUTBOUND_NO_PROXY", "")
	t.Setenv("DEPLOY_MODE", "saas")
	t.Setenv("KISSOPS_BACKEND", "postgres")
	t.Setenv("KISSOPS_PG_URL", "postgres://app@db/x")
	t.Setenv("KISSOPS_PG_ADMIN_URL", "postgres://admin@db/x")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "refused with DEPLOY_MODE=saas") {
		t.Fatalf("saas: err = %v", err)
	}
}
