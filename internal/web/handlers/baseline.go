// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"fmt"
	"time"
)

// BaselineWindow is the lookback every "Δ vs 7d" cell assumes. Bumping this
// requires re-thinking the comparison query in TransactionStore as well — keep
// them in sync.
const BaselineWindow = 7 * 24 * time.Hour

// BaselineProgress returns the human-readable progress string shown in the
// "baselining N/7d" empty-state cells, e.g. "12h / 7d" or "3d / 7d". It never
// returns "0" — sub-hour ages are clamped to "1h / 7d" so the user sees motion
// from the first page load instead of a deceptively empty progress.
func BaselineProgress(createdAt, now time.Time) string {
	elapsed := now.Sub(createdAt)
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed < 24*time.Hour {
		h := int(elapsed.Hours())
		if h < 1 {
			h = 1
		}
		return fmt.Sprintf("%dh / 7d", h)
	}
	return fmt.Sprintf("%dd / 7d", int(elapsed/(24*time.Hour)))
}

// IsBaselining reports whether a comparable-window baseline is still being
// collected (i.e. the source is younger than BaselineWindow).
func IsBaselining(createdAt, now time.Time) bool {
	return now.Sub(createdAt) < BaselineWindow
}
