// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"testing"
	"time"
)

// Anchor: Monday 2026-05-18 09:00:00 UTC. Picked deliberately because:
//   - 2026-05-18 is a Monday (so handoff_day="monday" + handoff_time="09:00" Europe/Paris
//     would translate cleanly when DST is in effect — Paris is UTC+02:00 in May)
//   - It's a date that's stable across the test suite's lifetime
var testAnchor = time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC)

func TestResolveOnCallIndex_WeeklyThreePerson(t *testing.T) {
	r := &Rotation{
		Cadence:  RotationCadenceWeekly,
		AnchorAt: testAnchor,
		UserIDs:  []UserID{"alice", "bob", "charlie"},
	}
	cases := []struct {
		name    string
		offset  int
		atDelta time.Duration
		want    int
	}{
		{"anchor exactly", 0, 0, 0},
		{"day 6 still shift 0", 0, 6 * 24 * time.Hour, 0},
		{"day 7 → shift 1 (bob)", 0, 7 * 24 * time.Hour, 1},
		{"day 13.5 still shift 1", 0, (7*24 + 12) * time.Hour, 1},
		{"day 14 → shift 2 (charlie)", 0, 14 * 24 * time.Hour, 2},
		{"day 21 → wraps to alice", 0, 21 * 24 * time.Hour, 0},
		{"day 28 → bob again", 0, 28 * 24 * time.Hour, 1},
		{"offset 1 at anchor = bob (secondary)", 1, 0, 1},
		{"offset 1 at day 7 = charlie", 1, 7 * 24 * time.Hour, 2},
		{"offset 1 at day 14 = alice (wrap)", 1, 14 * 24 * time.Hour, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			at := testAnchor.Add(tc.atDelta)
			got := ResolveOnCallIndex(r, tc.offset, at)
			if got != tc.want {
				t.Errorf("ResolveOnCallIndex(%v) = %d, want %d", tc.atDelta, got, tc.want)
			}
		})
	}
}

func TestResolveOnCallIndex_DailyTwoPerson(t *testing.T) {
	r := &Rotation{
		Cadence:  RotationCadenceDaily,
		AnchorAt: testAnchor,
		UserIDs:  []UserID{"alice", "bob"},
	}
	cases := []struct {
		name    string
		atDelta time.Duration
		want    int
	}{
		{"anchor", 0, 0},
		{"hour 23 still alice", 23 * time.Hour, 0},
		{"hour 24 → bob", 24 * time.Hour, 1},
		{"hour 48 → alice (wrap)", 48 * time.Hour, 0},
		{"hour 72 → bob", 72 * time.Hour, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveOnCallIndex(r, 0, testAnchor.Add(tc.atDelta))
			if got != tc.want {
				t.Errorf("ResolveOnCallIndex(+%v) = %d, want %d", tc.atDelta, got, tc.want)
			}
		})
	}
}

func TestResolveOnCallIndex_EdgeCases(t *testing.T) {
	t.Run("nil rotation", func(t *testing.T) {
		if got := ResolveOnCallIndex(nil, 0, testAnchor); got != -1 {
			t.Errorf("nil → %d, want -1", got)
		}
	})
	t.Run("empty roster", func(t *testing.T) {
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor}
		if got := ResolveOnCallIndex(r, 0, testAnchor); got != -1 {
			t.Errorf("empty → %d, want -1", got)
		}
	})
	t.Run("unknown cadence", func(t *testing.T) {
		r := &Rotation{Cadence: "fortnightly", AnchorAt: testAnchor, UserIDs: []UserID{"a"}}
		if got := ResolveOnCallIndex(r, 0, testAnchor); got != -1 {
			t.Errorf("unknown cadence → %d, want -1", got)
		}
	})
	t.Run("before anchor", func(t *testing.T) {
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor, UserIDs: []UserID{"a", "b"}}
		if got := ResolveOnCallIndex(r, 0, testAnchor.Add(-time.Hour)); got != -1 {
			t.Errorf("pre-anchor → %d, want -1", got)
		}
	})
	t.Run("single-person roster always returns 0", func(t *testing.T) {
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor, UserIDs: []UserID{"solo"}}
		for _, delta := range []time.Duration{0, 7 * 24 * time.Hour, 14 * 24 * time.Hour, 21 * 24 * time.Hour} {
			if got := ResolveOnCallIndex(r, 0, testAnchor.Add(delta)); got != 0 {
				t.Errorf("+%v → %d, want 0", delta, got)
			}
		}
	})
	t.Run("negative offset normalises", func(t *testing.T) {
		// Defensive: callers pass 0/1, but the math should not panic on -1.
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor, UserIDs: []UserID{"a", "b", "c"}}
		// shift 0, offset -1 → ((0 + -1) % 3 + 3) % 3 = 2
		if got := ResolveOnCallIndex(r, -1, testAnchor); got != 2 {
			t.Errorf("negative offset at anchor → %d, want 2", got)
		}
	})
}

func TestResolveOnCallIndex_AcrossDSTBoundary(t *testing.T) {
	// 2026-03-29 02:00 Europe/Paris is the spring-forward moment (UTC+01 → UTC+02).
	// Pick an anchor a week BEFORE that boundary and check that shift 1 still
	// resolves correctly across it. Because anchor + cadence math is in UTC
	// and Duration is a fixed nanosecond count, DST cannot perturb the
	// rotation; only the displayed local handoff time would shift by an hour.
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skipf("Europe/Paris tzdata unavailable: %v", err)
	}
	// Sunday 2026-03-22 09:00 Paris time (before spring-forward).
	anchor := time.Date(2026, 3, 22, 9, 0, 0, 0, paris).UTC()
	r := &Rotation{
		Cadence:  RotationCadenceWeekly,
		AnchorAt: anchor,
		UserIDs:  []UserID{"alice", "bob"},
	}
	// Exactly 7 days later (in UTC). The local Paris clock has advanced by 1
	// hour due to DST, but the rotation math is anchored to UTC.
	at := anchor.Add(7 * 24 * time.Hour)
	if got := ResolveOnCallIndex(r, 0, at); got != 1 {
		t.Errorf("week-across-DST → %d, want 1 (bob)", got)
	}
	// And 14 days later wraps back to alice.
	if got := ResolveOnCallIndex(r, 0, anchor.Add(14*24*time.Hour)); got != 0 {
		t.Errorf("two-weeks-across-DST → %d, want 0 (alice)", got)
	}
}

func TestNextShiftChanges_Weekly(t *testing.T) {
	r := &Rotation{
		Cadence:  RotationCadenceWeekly,
		AnchorAt: testAnchor, // Mon 2026-05-18 09:00 UTC
		UserIDs:  []UserID{"alice", "bob", "charlie"},
	}
	// Ask at anchor+30min: next change is at anchor+7d (bob), then +14d (charlie),
	// then +21d (alice again).
	got := NextShiftChanges(r, testAnchor.Add(30*time.Minute), 4)
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4", len(got))
	}
	wantAt := []time.Duration{7 * 24 * time.Hour, 14 * 24 * time.Hour, 21 * 24 * time.Hour, 28 * 24 * time.Hour}
	wantUID := []UserID{"bob", "charlie", "alice", "bob"}
	for i, c := range got {
		expected := testAnchor.Add(wantAt[i])
		if !c.At.Equal(expected) {
			t.Errorf("[%d] At = %v, want %v", i, c.At, expected)
		}
		if c.UserID != wantUID[i] {
			t.Errorf("[%d] UserID = %s, want %s", i, c.UserID, wantUID[i])
		}
	}
}

func TestNextShiftChanges_Daily(t *testing.T) {
	r := &Rotation{
		Cadence:  RotationCadenceDaily,
		AnchorAt: testAnchor,
		UserIDs:  []UserID{"alice", "bob"},
	}
	// Mid-shift: next change is in 24h - 30min, then +48h - 30min...
	got := NextShiftChanges(r, testAnchor.Add(30*time.Minute), 3)
	if len(got) != 3 {
		t.Fatalf("len = %d", len(got))
	}
	if !got[0].At.Equal(testAnchor.Add(24*time.Hour)) || got[0].UserID != "bob" {
		t.Errorf("[0] = %+v, want at=+24h uid=bob", got[0])
	}
	if got[1].UserID != "alice" || got[2].UserID != "bob" {
		t.Errorf("uids = %s/%s, want alice/bob", got[1].UserID, got[2].UserID)
	}
}

func TestNextShiftChanges_BeforeAnchor(t *testing.T) {
	r := &Rotation{
		Cadence:  RotationCadenceWeekly,
		AnchorAt: testAnchor,
		UserIDs:  []UserID{"a", "b"},
	}
	got := NextShiftChanges(r, testAnchor.Add(-time.Hour), 2)
	if len(got) != 2 {
		t.Fatalf("len = %d", len(got))
	}
	// First change = the anchor itself (shift 1's start), so user a.
	if !got[0].At.Equal(testAnchor) || got[0].UserID != "a" {
		t.Errorf("[0] = %+v, want at=anchor uid=a", got[0])
	}
}

func TestNextShiftChanges_EdgeCases(t *testing.T) {
	t.Run("nil rotation", func(t *testing.T) {
		if NextShiftChanges(nil, testAnchor, 5) != nil {
			t.Error("expected nil")
		}
	})
	t.Run("empty roster", func(t *testing.T) {
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor}
		if NextShiftChanges(r, testAnchor, 5) != nil {
			t.Error("expected nil for empty roster")
		}
	})
	t.Run("n <= 0", func(t *testing.T) {
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor, UserIDs: []UserID{"a"}}
		if NextShiftChanges(r, testAnchor, 0) != nil {
			t.Error("expected nil for n=0")
		}
	})
	t.Run("single-person roster", func(t *testing.T) {
		r := &Rotation{Cadence: RotationCadenceWeekly, AnchorAt: testAnchor, UserIDs: []UserID{"solo"}}
		got := NextShiftChanges(r, testAnchor.Add(time.Minute), 3)
		if len(got) != 3 {
			t.Fatalf("len = %d", len(got))
		}
		for i, c := range got {
			if c.UserID != "solo" {
				t.Errorf("[%d] uid = %s, want solo (cycle of one)", i, c.UserID)
			}
		}
	})
}

func TestNextHandoffAfter(t *testing.T) {
	r := &Rotation{
		Cadence:  RotationCadenceWeekly,
		AnchorAt: testAnchor,
		UserIDs:  []UserID{"a", "b"},
	}
	cases := []struct {
		name    string
		atDelta time.Duration
		want    time.Duration // expected delta from testAnchor
	}{
		{"at anchor → next is +1 period", 0, 7 * 24 * time.Hour},
		{"midway → next is +1 period", 3*24*time.Hour + 12*time.Hour, 7 * 24 * time.Hour},
		{"+7d → next is +2 periods", 7 * 24 * time.Hour, 14 * 24 * time.Hour},
		{"+13d → next is +2 periods", 13 * 24 * time.Hour, 14 * 24 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := NextHandoffAfter(r, testAnchor.Add(tc.atDelta))
			want := testAnchor.Add(tc.want)
			if !got.Equal(want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}

	t.Run("before anchor returns anchor", func(t *testing.T) {
		got := NextHandoffAfter(r, testAnchor.Add(-time.Hour))
		if !got.Equal(testAnchor) {
			t.Errorf("got %v, want anchor %v", got, testAnchor)
		}
	})

	t.Run("unknown cadence → zero", func(t *testing.T) {
		bad := &Rotation{Cadence: "never", AnchorAt: testAnchor, UserIDs: []UserID{"a"}}
		if got := NextHandoffAfter(bad, testAnchor); !got.IsZero() {
			t.Errorf("got %v, want zero", got)
		}
	})

	t.Run("nil rotation → zero", func(t *testing.T) {
		if got := NextHandoffAfter(nil, testAnchor); !got.IsZero() {
			t.Errorf("got %v, want zero", got)
		}
	})
}
