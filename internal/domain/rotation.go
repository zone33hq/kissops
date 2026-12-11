// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

type (
	RotationID         string
	RotationOverrideID string
)

// Rotation is an on-call "playlist": an ordered roster of users, a fixed
// cadence (weekly|daily), and an anchor instant that marks the start of
// shift 1. The user on duty at time `t` is computed by elapsed-time math —
// no shift table, no calendar pre-generation, no DST math.
//
// Timezone is purely for human display ("handoff Mondays at 09:00
// Europe/Paris"). The math layer only ever cares about AnchorAt (a UTC
// instant) and the fixed cadence Duration.
type Rotation struct {
	ID          RotationID
	OrgID       OrgID
	Name        string
	Cadence     string    // "weekly" | "daily"
	HandoffDay  string    // "" for daily; "monday".."sunday" for weekly
	HandoffTime string    // "HH:MM" in the rotation's timezone
	Timezone    string    // IANA, e.g. "Europe/Paris"
	AnchorAt    time.Time // UTC instant of shift 1 start
	UserIDs     []UserID  // ordered roster
	CreatedAt   time.Time
}

// RotationOverride is a "Take the Pager" entry: replaces the on-call user
// at offset 0 for the [StartsAt, EndsAt) window. Overlapping active
// overrides are disambiguated by MAX(CreatedAt). CancelledAt soft-cancels
// for audit.
type RotationOverride struct {
	ID          RotationOverrideID
	RotationID  RotationID
	OrgID       OrgID
	UserID      UserID
	StartsAt    time.Time
	EndsAt      time.Time
	CreatedBy   UserID
	CreatedAt   time.Time
	CancelledAt *time.Time
}

// OnCallTarget is a stage-level reference to "the current on-call user of
// this rotation". Offset 0 = primary; 1 = secondary; etc. Stored on
// EscalationStage and resolved at dispatch time by the escalator.
type OnCallTarget struct {
	RotationID RotationID `json:"rotation_id"`
	Offset     int        `json:"offset"`
}

// Rotation cadence constants. The storage layer validates against these.
const (
	RotationCadenceWeekly = "weekly"
	RotationCadenceDaily  = "daily"
)

// cadenceDuration returns the fixed period for a known cadence. For
// unknown cadences the zero duration is returned and ResolveOnCallIndex
// treats this as an error condition (returns -1).
func cadenceDuration(cadence string) time.Duration {
	switch cadence {
	case RotationCadenceWeekly:
		return 7 * 24 * time.Hour
	case RotationCadenceDaily:
		return 24 * time.Hour
	default:
		return 0
	}
}

// ResolveOnCallIndex is the pure resolver: given a rotation snapshot and a
// moment in time, which roster index holds the on-call slot for `offset`?
//
// Returns -1 when:
//   - rotation is nil or roster is empty
//   - cadence is unknown
//   - `at` is strictly before AnchorAt (no shift 0 — by convention the
//     caller logs a warning and falls back to roster[0] if desired)
//
// The function is pure and deterministic; it does NOT consult overrides.
// Override-aware resolution is a layer above (MetaStore.ResolveOnCall).
func ResolveOnCallIndex(r *Rotation, offset int, at time.Time) int {
	if r == nil || len(r.UserIDs) == 0 {
		return -1
	}
	period := cadenceDuration(r.Cadence)
	if period == 0 {
		return -1
	}
	elapsed := at.Sub(r.AnchorAt)
	if elapsed < 0 {
		return -1
	}
	shift := int64(elapsed / period)
	n := int64(len(r.UserIDs))
	// Normalise into [0, n). Handles negative offset defensively (callers
	// pass 0/1 in practice, but rotation math should not panic on -1 either).
	idx := ((shift+int64(offset))%n + n) % n
	return int(idx)
}

// CurrentShiftStart returns the UTC instant at which the shift containing
// `at` began. Returns zero time if cadence is unknown, the rotation is
// nil, or `at` is strictly before AnchorAt.
//
// Pairs with NextHandoffAfter to bracket the current shift's window
// [CurrentShiftStart, NextHandoffAfter).
func CurrentShiftStart(r *Rotation, at time.Time) time.Time {
	if r == nil {
		return time.Time{}
	}
	period := cadenceDuration(r.Cadence)
	if period == 0 || at.Before(r.AnchorAt) {
		return time.Time{}
	}
	elapsed := at.Sub(r.AnchorAt)
	completed := elapsed / period
	return r.AnchorAt.Add(completed * period)
}

// NextHandoffAfter returns the UTC instant of the next cadence boundary
// strictly after `at`. Used by the "Take the Pager / until next handoff"
// flow to compute the override's ends_at server-side.
//
// Returns the zero time when cadence is unknown or `at` is before anchor
// (the caller should fall back to a fixed duration like 4h in that case).
func NextHandoffAfter(r *Rotation, at time.Time) time.Time {
	if r == nil {
		return time.Time{}
	}
	period := cadenceDuration(r.Cadence)
	if period == 0 {
		return time.Time{}
	}
	if at.Before(r.AnchorAt) {
		return r.AnchorAt
	}
	elapsed := at.Sub(r.AnchorAt)
	completed := elapsed / period
	return r.AnchorAt.Add((completed + 1) * period)
}

// ShiftChange is one handoff event: At is the UTC instant at which the
// shift switches over, UserID is the roster member who BECOMES the
// primary on-call at that moment.
type ShiftChange struct {
	At     time.Time
	UserID UserID
}

// NextShiftChanges returns the next n handoff events strictly after
// `after`, in chronological order. For rotations whose AnchorAt is still
// in the future, the first event is the anchor itself (shift 1's start).
//
// Empty roster, unknown cadence, or n <= 0 → nil. Single-person rosters
// still produce n entries (the same user every time), which is the
// correct semantic: a handoff still occurs at each cadence boundary,
// it just lands on the same person.
func NextShiftChanges(r *Rotation, after time.Time, n int) []ShiftChange {
	if r == nil || len(r.UserIDs) == 0 || n <= 0 {
		return nil
	}
	period := cadenceDuration(r.Cadence)
	if period == 0 {
		return nil
	}
	var firstChange time.Time
	if after.Before(r.AnchorAt) {
		firstChange = r.AnchorAt
	} else {
		elapsed := after.Sub(r.AnchorAt)
		completed := elapsed / period
		firstChange = r.AnchorAt.Add((completed + 1) * period)
	}
	out := make([]ShiftChange, 0, n)
	for i := 0; i < n; i++ {
		at := firstChange.Add(time.Duration(i) * period)
		idx := ResolveOnCallIndex(r, 0, at)
		if idx < 0 || idx >= len(r.UserIDs) {
			continue
		}
		out = append(out, ShiftChange{At: at, UserID: r.UserIDs[idx]})
	}
	return out
}
