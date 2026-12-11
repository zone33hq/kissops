// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfstat

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// reset clears the process-wide beat map between tests. Test-only: nothing in
// the production code needs to clear beats mid-process.
func reset() {
	beatMu.Lock()
	beats = map[string]BeatRecord{}
	beatMu.Unlock()
}

func TestLogTapCountsBySiteAndKeepsNoText(t *testing.T) {
	tap := NewLogTap()
	// The shape log.Lshortfile produces.
	fmt.Fprintln(tap, "2026/09/12 14:30:00 pruner.go:99: retention: prune org acme-corp: boom")
	fmt.Fprintln(tap, "2026/09/12 14:30:01 pruner.go:99: retention: prune org acme-corp: boom")
	fmt.Fprintln(tap, "2026/09/12 14:30:02 escalator.go:42: escalator: tick")

	sites := tap.Snapshot()
	if len(sites) != 2 {
		t.Fatalf("got %d sites, want 2: %+v", len(sites), sites)
	}
	byName := map[string]int64{}
	for _, s := range sites {
		byName[s.Site] = s.Count
		if strings.Contains(s.Site, "acme-corp") || strings.Contains(s.Site, "retention:") {
			t.Fatalf("site key retained message text: %q", s.Site)
		}
	}
	if byName["pruner.go:99"] != 2 {
		t.Fatalf("pruner.go:99 counted %d, want 2", byName["pruner.go:99"])
	}
}

func TestLogTapIgnoresALineWithNoSite(t *testing.T) {
	tap := NewLogTap()
	fmt.Fprintln(tap, "a line written before log.SetFlags took effect")
	if got := tap.Snapshot(); len(got) != 0 {
		t.Fatalf("got %+v, want nothing countable", got)
	}
}

func TestBeatRecordsTheErrorTypeNotTheMessage(t *testing.T) {
	reset()
	Beat("pruner", fmt.Errorf("prune org acme-corp: %w", errors.New("disk full")),
		map[string]int64{"rows": 313000})

	beats := Beats()
	if len(beats) != 1 {
		t.Fatalf("got %d beats, want 1", len(beats))
	}
	b := beats[0]
	if strings.Contains(b.ErrType, "acme-corp") || strings.Contains(b.ErrType, "disk full") {
		t.Fatalf("beat retained an error message: %q", b.ErrType)
	}
	if b.ErrType == "" {
		t.Fatal("a failing beat must record that it failed")
	}
	if b.Fields["rows"] != 313000 {
		t.Fatalf("fields lost: %+v", b.Fields)
	}
}

func TestBeatKeepsOnlyTheLatestPerWorker(t *testing.T) {
	reset()
	Beat("pruner", nil, nil)
	Beat("pruner", nil, nil)
	if got := len(Beats()); got != 1 {
		t.Fatalf("got %d beats for one worker, want 1", got)
	}
}

// TestBeatClonesTheCallersMap proves Beat does not alias the caller's map: a
// worker that keeps its fields map as long-lived state and mutates it on the
// next tick must not retroactively change what an already-recorded beat
// reported.
func TestBeatClonesTheCallersMap(t *testing.T) {
	reset()
	fields := map[string]int64{"rows": 313000}
	Beat("pruner", nil, fields)

	// Mutate the caller's own map after the call returns.
	fields["rows"] = 999999
	fields["extra"] = 1

	got := Beats()
	if len(got) != 1 {
		t.Fatalf("got %d beats, want 1", len(got))
	}
	if got[0].Fields["rows"] != 313000 {
		t.Fatalf("Beats() reflects the caller's post-call mutation: %+v", got[0].Fields)
	}
	if _, ok := got[0].Fields["extra"]; ok {
		t.Fatalf("Beats() picked up a key added after Beat returned: %+v", got[0].Fields)
	}
}

// TestBeatsClonesOnTheWayOut proves Beats() does not hand out a reference to
// stored state: a consumer (e.g. the JSON encoder in Task 10) that mutates
// the map it got back from Beats() must not corrupt what is stored, and must
// not risk racing a concurrent Beat on the real map.
func TestBeatsClonesOnTheWayOut(t *testing.T) {
	reset()
	Beat("pruner", nil, map[string]int64{"rows": 313000})

	got := Beats()
	got[0].Fields["rows"] = 999999
	got[0].Fields["extra"] = 1

	again := Beats()
	if again[0].Fields["rows"] != 313000 {
		t.Fatalf("stored state changed after mutating a returned map: %+v", again[0].Fields)
	}
	if _, ok := again[0].Fields["extra"]; ok {
		t.Fatalf("stored state picked up a key added to a returned map: %+v", again[0].Fields)
	}
}

func TestExtractSiteLineShapes(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{
			name: "date-time-shortfile, the awkward case",
			// The date itself contains slashes; the walk-back must stop at
			// the space before the filename, not get fooled by "09/12".
			line: "2026/09/12 14:30:00 pruner.go:99: retention: prune org acme-corp: boom",
			want: "pruner.go:99",
		},
		{
			name: "microseconds flag adds a fractional second",
			line: "2026/09/12 14:30:00.123456 pruner.go:99: retention: prune org acme-corp: boom",
			want: "pruner.go:99",
		},
		{
			name: "shortfile with no date/time flags at all",
			line: "pruner.go:99: retention: prune org acme-corp: boom",
			want: "pruner.go:99",
		},
		{
			name: "longfile: full path, walk-back stops at the last slash",
			line: "2026/09/12 14:30:00 /app/internal/retention/pruner.go:99: retention: prune org acme-corp: boom",
			want: "pruner.go:99",
		},
		{
			name: "no site at all",
			line: "a line written before log.SetFlags took effect",
			want: "",
		},
		{
			name: "a .go: token with no digits after it is not a site",
			line: "2026/09/12 14:30:00 something went wrong in config.go: parse error",
			want: "",
		},
		{
			name: "first .go:NN token wins even if the message contains another",
			line: "2026/09/12 14:30:00 escalator.go:42: escalator: processing config.go:5 lines",
			want: "escalator.go:42",
		},
		{
			name: "empty line",
			line: "",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractSite([]byte(tc.line)); got != tc.want {
				t.Errorf("extractSite(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}
}

// TestLogTapSnapshotNeverContainsMessageBytes proves the safety property by
// example, not just by the two shapes above: it renders the *entire*
// Snapshot() output (via %+v, which is what a JSON marshaler would also
// reach into) and asserts a customer string that was fed to the tap does not
// survive anywhere in it — not just absent from the Site field.
func TestLogTapSnapshotNeverContainsMessageBytes(t *testing.T) {
	tap := NewLogTap()
	const orgID = "acme-corp-98213"
	const email = "alice@acme-corp-98213.example"
	fmt.Fprintln(tap, "2026/09/12 14:30:00 pruner.go:99: retention: prune org "+orgID+
		": failed for user "+email+": boom")

	dump := fmt.Sprintf("%+v", tap.Snapshot())
	if strings.Contains(dump, orgID) {
		t.Fatalf("Snapshot() output leaked the org ID: %q", dump)
	}
	if strings.Contains(dump, email) {
		t.Fatalf("Snapshot() output leaked the email: %q", dump)
	}
	if strings.Contains(dump, "acme-corp") {
		t.Fatalf("Snapshot() output leaked a customer substring: %q", dump)
	}
}

// TestBeatOutputNeverContainsErrorMessageBytes proves the same property for
// Beat: an error wrapping a customer string must not survive into Beats(),
// checked over the whole record, not just the ErrType field.
func TestBeatOutputNeverContainsErrorMessageBytes(t *testing.T) {
	reset()
	const orgID = "acme-corp-98213"
	const email = "alice@acme-corp-98213.example"
	err := fmt.Errorf("prune org %s: user %s not found: %w", orgID, email, errors.New("disk full, path /var/lib/acme-corp-98213/db"))
	Beat("pruner", err, map[string]int64{"rows": 313000})

	dump := fmt.Sprintf("%+v", Beats())
	if strings.Contains(dump, orgID) {
		t.Fatalf("Beats() output leaked the org ID: %q", dump)
	}
	if strings.Contains(dump, email) {
		t.Fatalf("Beats() output leaked the email: %q", dump)
	}
	if strings.Contains(dump, "disk full") {
		t.Fatalf("Beats() output leaked the wrapped error message: %q", dump)
	}
	if strings.Contains(dump, "acme-corp") {
		t.Fatalf("Beats() output leaked a customer substring: %q", dump)
	}
}

func TestConcurrentUseIsSafe(t *testing.T) {
	reset()
	tap := NewLogTap()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fmt.Fprintln(tap, "2026/09/12 14:30:00 worker.go:10: x")
			Beat("w", nil, map[string]int64{"n": 1})
			_ = tap.Snapshot()
			_ = Beats()
		}()
	}
	wg.Wait()
}

func TestLogTapCountRecordsASite(t *testing.T) {
	tap := NewLogTap()
	tap.Count("pruner.go:99")
	tap.Count("pruner.go:99")
	tap.Count("")
	snap := tap.Snapshot()
	if len(snap) != 1 || snap[0].Site != "pruner.go:99" || snap[0].Count != 2 {
		t.Fatalf("snapshot = %+v, want one site counted twice and the empty site ignored", snap)
	}
}
