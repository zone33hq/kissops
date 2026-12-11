// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"encoding/json"
	"testing"
)

// TestMigration0025_RewritesSlackChannels exercises 0025 by simulating an
// existing install that has a slack channel before the migration ran. We open
// a fresh in-memory DB (which applies ALL migrations, including 0025 itself),
// then insert a slack-shaped row, roll the schema_migrations table back to
// version 23, and call ApplyMigrations again — that re-runs 0025 against our
// seeded row.
func TestMigration0025_RewritesSlackChannels(t *testing.T) {
	ctx := context.Background()
	d, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	if _, err := d.SQL().ExecContext(ctx,
		`INSERT INTO notification_channels(id, org_id, name, kind, config_json, created_at)
		 VALUES ('ch_slack', 'org_1', 'ops-slack', 'slack', json_object('url','https://hooks.slack.com/services/T/B/X'), '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed slack row: %v", err)
	}

	// Replay 0025 directly against the seeded row. We bypass ApplyMigrations
	// here because it only runs migrations with version > current — and
	// re-running everything from 25 upward is unsafe (ALTER TABLE ADD COLUMN
	// in later migrations isn't idempotent in SQLite). Executing 0025's body
	// in isolation tests exactly what we want: its transform logic.
	body, err := migrationsFS.ReadFile("migrations/0025_channels_slack_to_webhook.sql")
	if err != nil {
		t.Fatalf("read migration 0025: %v", err)
	}
	if _, err := d.SQL().ExecContext(ctx, string(body)); err != nil {
		t.Fatalf("re-exec 0025: %v", err)
	}

	row := d.SQL().QueryRowContext(ctx,
		`SELECT kind, config_json FROM notification_channels WHERE id = 'ch_slack'`)
	var kind, cfgJSON string
	if err := row.Scan(&kind, &cfgJSON); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if kind != "webhook" {
		t.Errorf("kind = %q, want webhook", kind)
	}
	var cfg map[string]string
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		t.Fatalf("config_json not a string map: %v; raw=%s", err, cfgJSON)
	}
	if cfg["preset_id"] != "slack" {
		t.Errorf("preset_id = %q, want slack", cfg["preset_id"])
	}
	if cfg["method"] != "POST" {
		t.Errorf("method = %q, want POST", cfg["method"])
	}
	if cfg["url_template"] != "https://hooks.slack.com/services/T/B/X" {
		t.Errorf("url_template = %q", cfg["url_template"])
	}
	if cfg["body_template"] == "" || !contains(cfg["body_template"], `"text"`) {
		t.Errorf("body_template missing slack shape: %q", cfg["body_template"])
	}
	if cfg["headers_json"] == "" || !contains(cfg["headers_json"], "application/json") {
		t.Errorf("headers_json missing Content-Type: %q", cfg["headers_json"])
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
