// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package web

import "testing"

func TestTriggerLabelFn(t *testing.T) {
	cases := map[string]string{
		"uptime_down":           "Uptime probe failed",
		"cron_missed":           "Missed heartbeat",
		"backup_shrunk":         "Backup shrank",
		"tls_expiring":          "TLS certificate expiring",
		"error_spike":           "Error spike",
		"error_group_threshold": "Error group over threshold",
		"host_offline":          "Host offline",
		"foo_bar":               "foo bar",
	}
	for kind, want := range cases {
		if got := triggerLabelFn(kind); got != want {
			t.Errorf("triggerLabelFn(%q) = %q, want %q", kind, got, want)
		}
	}
}
