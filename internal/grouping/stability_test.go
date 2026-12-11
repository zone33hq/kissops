// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

var update = flag.Bool("update", false, "rewrite testdata/hash_stability.json want_hash fields")

type stabilityCase struct {
	Name     string            `json:"name"`
	Event    domain.ErrorEvent `json:"event"`
	WantHash string            `json:"want_hash"`
}

const stabilityPath = "testdata/hash_stability.json"

func loadStability(t *testing.T) []stabilityCase {
	t.Helper()
	raw, err := os.ReadFile(stabilityPath)
	if err != nil {
		t.Fatal(err)
	}
	var cases []stabilityCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// TestHashStability is the guard against the Sentry Trap in reverse: the
// normalizer is the single canonical grouping rule, and changing it splits
// every existing group in every customer's database. A hash change here
// must be a deliberate act (run with -update and commit the diff).
func TestHashStability(t *testing.T) {
	cases := loadStability(t)
	h := NewHasher()
	changed := false
	for i := range cases {
		c := &cases[i]
		got := h.HashError(&c.Event)
		if *update {
			if c.WantHash != got {
				changed = true
			}
			c.WantHash = got
			continue
		}
		if c.WantHash == "" {
			t.Errorf("%s: want_hash is empty; run `go test ./internal/grouping -run TestHashStability -update`", c.Name)
			continue
		}
		if got != c.WantHash {
			t.Errorf("%s: hash drifted\n got %s\nwant %s\nA normalizer change splits every existing error group. If intended, re-run with -update and say so in the commit.", c.Name, got, c.WantHash)
		}
	}
	if *update {
		out, _ := json.MarshalIndent(cases, "", "  ")
		if err := os.WriteFile(stabilityPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		if changed {
			t.Log("hash_stability.json rewritten")
		}
	}
}

// TestHashIgnoresAbsolutePath: the two ZeroDivisionError entries differ only
// in AbsPath and must group together.
func TestHashIgnoresAbsolutePath(t *testing.T) {
	cases := loadStability(t)
	h := NewHasher()
	var twins []string
	for _, c := range cases {
		if c.Event.ExcType == "ZeroDivisionError" {
			twins = append(twins, h.HashError(&c.Event))
		}
	}
	if len(twins) != 2 || twins[0] != twins[1] {
		t.Fatalf("twin ZeroDivisionError events must share a hash, got %v", twins)
	}
}

// TestNormalizeIdempotent: normalizing is a pure function of the event and
// does not mutate its input.
func TestNormalizeIdempotent(t *testing.T) {
	for _, c := range loadStability(t) {
		ev := c.Event
		first := Normalize(&ev)
		second := Normalize(&ev)
		if !bytes.Equal(first, second) {
			t.Errorf("%s: Normalize not stable across calls", c.Name)
		}
	}
}
