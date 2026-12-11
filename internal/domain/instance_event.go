// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

// InstanceEvent is one warning or error the server logged about itself.
// Instance-scoped: it has
// no org, and on SaaS only instance operators may read it.
type InstanceEvent struct {
	ID      string
	At      time.Time // first occurrence
	LastAt  time.Time // latest occurrence; equals At until a repeat is merged in
	Level   string    // "WARN" or "ERROR", as slog.Level.String() spells them
	Site    string    // "file.go:NN", the call site
	Msg     string    // constant by construction (I3)
	Attrs   map[string]string
	Repeats int // 1 on insert
}

// The instance error log's bounds (I6, I7).
const (
	InstanceEventsKeep     = 200
	InstanceEventsMaxAge   = 30 * 24 * time.Hour
	InstanceEventsCoalesce = 60 * time.Second
)
