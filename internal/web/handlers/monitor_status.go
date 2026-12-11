// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// MonitorState is the one vocabulary every surface (monitors list, warroom
// cards, home grid) uses for a ping monitor. Before this, the list knew only
// "late"/"ok" while the cards counted never-pinged crons as late, so the same
// monitor read "ok" on one page and "late" on another.
type MonitorState string

const (
	MonitorOK      MonitorState = "ok"      // fresh and last report was ok
	MonitorDown    MonitorState = "down"    // last report was a failure
	MonitorLate    MonitorState = "late"    // nothing heard within expected + grace
	MonitorWaiting MonitorState = "waiting" // never reported, still inside the first window
	// MonitorUnmeasured is distinct from both ok and down: the last report was
	// probes.StatusUnknown — our own probe never got an answer from the target
	// (shutdown, blocked egress) — which is excluded from availability by
	// design (see probes.FailureStatus) and must not silently read as "ok"
	// either. D5 of the 2026-10-07 uptime UI revamp.
	MonitorUnmeasured MonitorState = "unmeasured"
)

// MonitorStateOf classifies m given its most recent event (nil = never).
func MonitorStateOf(m domain.PingMonitor, last *domain.PingEvent, now time.Time) MonitorState {
	window := m.ExpectedEvery + m.GraceWindow
	if last == nil {
		if now.Sub(m.CreatedAt) > window {
			return MonitorLate
		}
		return MonitorWaiting
	}
	if now.Sub(last.Timestamp) > window {
		return MonitorLate
	}
	switch last.Status {
	case "ok":
		return MonitorOK
	case "unknown":
		return MonitorUnmeasured
	default:
		return MonitorDown
	}
}

// Label is the short word shown next to the status dot.
func (s MonitorState) Label(kind string) string {
	switch s {
	case MonitorDown:
		if domain.IsActiveMonitorKind(kind) {
			return "down"
		}
		return "failed"
	case MonitorLate:
		return "late"
	case MonitorWaiting:
		return "waiting for first ping"
	case MonitorUnmeasured:
		return "unmeasured"
	default:
		return "ok"
	}
}
