// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestMonitorStateOf(t *testing.T) {
	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	mon := func(kind string, createdAgo time.Duration) domain.PingMonitor {
		return domain.PingMonitor{Kind: kind, ExpectedEvery: 5 * time.Minute, GraceWindow: time.Minute, CreatedAt: now.Add(-createdAgo)}
	}
	ping := func(ago time.Duration, status string) *domain.PingEvent {
		return &domain.PingEvent{Timestamp: now.Add(-ago), Status: status}
	}
	cases := []struct {
		name string
		m    domain.PingMonitor
		last *domain.PingEvent
		want MonitorState
	}{
		{"cron never pinged, inside first window", mon("cron", 2*time.Minute), nil, MonitorWaiting},
		{"cron never pinged, past first window", mon("cron", 10*time.Minute), nil, MonitorLate},
		{"cron fresh ok ping", mon("cron", time.Hour), ping(time.Minute, "ok"), MonitorOK},
		{"cron stale ping", mon("cron", time.Hour), ping(20*time.Minute, "ok"), MonitorLate},
		{"cron reported failure", mon("cron", time.Hour), ping(time.Minute, "fail"), MonitorDown},
		{"uptime probe failed recently", mon("uptime", time.Hour), ping(30*time.Second, "fail"), MonitorDown},
		{"uptime probe ok recently", mon("uptime", time.Hour), ping(30*time.Second, "ok"), MonitorOK},
		{"uptime no probe yet", mon("uptime", time.Minute), nil, MonitorWaiting},
		// D5: "unknown" means our own probe failed (shutdown, blocked egress) —
		// excluded from availability by design, and must read as its own state,
		// not "ok" (it is not ok) and not "down" (the target did not fail).
		{"uptime last probe unknown (our own egress blocked)", mon("uptime", time.Hour), ping(30*time.Second, "unknown"), MonitorUnmeasured},
		{"cron last ping unknown", mon("cron", time.Hour), ping(time.Minute, "unknown"), MonitorUnmeasured},
	}
	for _, tc := range cases {
		if got := MonitorStateOf(tc.m, tc.last, now); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestMonitorState_Label(t *testing.T) {
	if got := MonitorUnmeasured.Label("uptime"); got != "unmeasured" {
		t.Errorf("unmeasured label = %q, want %q", got, "unmeasured")
	}
	if got := MonitorUnmeasured.Label("cron"); got != "unmeasured" {
		t.Errorf("unmeasured label (cron) = %q, want %q", got, "unmeasured")
	}
}
