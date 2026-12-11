// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import "testing"

// TestDemoConfig_LoadsAndValidates loads the Django demo's kissops.yaml —
// the reference integration prospects and HexaStack copy — the same way
// `kissops-cli apply` does, with PROBE_URL standing in for the demo's uptime
// target. It exists to keep the demo file honest: a typo or a field the
// schema rejects breaks this test before it breaks a demo operator's day.
func TestDemoConfig_LoadsAndValidates(t *testing.T) {
	raw := readFile(t, "../../examples/django-demo/kissops.yaml")
	cfg, missing, err := Load(raw, mapLookup(map[string]string{"PROBE_URL": "http://localhost:8000"}), false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(missing) != 0 {
		t.Fatalf("missing = %v, want none", missing)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	if cfg.Project != "demos-django" {
		t.Errorf("project = %q, want demos-django", cfg.Project)
	}
	if cfg.Monitors == nil || cfg.Monitors.Uptime == nil || len(*cfg.Monitors.Uptime) != 1 {
		t.Fatalf("monitors.uptime = %+v, want exactly one entry", cfg.Monitors)
	}
	if up := (*cfg.Monitors.Uptime)[0]; up.Name != "django-uptime" || up.URL != "http://localhost:8000" {
		t.Errorf("uptime[0] = %+v, want name django-uptime, url from PROBE_URL", up)
	}
	if cfg.Monitors.Cron == nil || len(*cfg.Monitors.Cron) != 2 {
		t.Fatalf("monitors.cron = %+v, want django-healthy and django-flaky", cfg.Monitors.Cron)
	}
	names := map[string]bool{}
	for _, c := range *cfg.Monitors.Cron {
		names[c.Name] = true
	}
	if !names["django-healthy"] || !names["django-flaky"] {
		t.Errorf("cron names = %v, want django-healthy and django-flaky", names)
	}
	if cfg.Backups == nil || len(*cfg.Backups) != 2 {
		t.Fatalf("backups = %+v, want the two sources run_backups.py posts", cfg.Backups)
	}
	if cfg.Browser == nil || len(cfg.Browser.Origins) != 0 {
		t.Fatalf("browser = %+v, want a declared section with no origins", cfg.Browser)
	}
	if cfg.Alerts == nil || cfg.Alerts.RoutingKeys == nil || len(*cfg.Alerts.RoutingKeys) != 0 {
		t.Errorf("alerts = %+v, want routing_keys declared empty (managed, so --prune can revoke stale django-default keys)", cfg.Alerts)
	}
}
