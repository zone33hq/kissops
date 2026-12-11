// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"fmt"
	"time"
)

// HumanDur renders a duration the way an operator says it: "7d", "1h30m",
// "5m", "45s". Go's own String() ("168h0m0s") is for logs, not screens.
func HumanDur(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		h := int(d.Hours())
		m := int(d.Minutes()) % 60
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%dm", h, m)
	}
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	if h == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd%dh", days, h)
}

// HumanAgo renders how long ago something happened: "just now", "3m ago".
func HumanAgo(d time.Duration) string {
	if d < 5*time.Second {
		return "just now"
	}
	return HumanDur(d) + " ago"
}
