// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package storage_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"testing"
)

// The engines have separate histories below this line and nothing to compare:
// SQLite runs 0001-0035 as real history, Postgres collapses the same end state
// into one baseline (0035) and then carries three migrations with no SQLite
// counterpart at all — 0036 and 0037 are row-level security, which SQLite does
// not have, and 0038 catches up a sequence, which SQLite does not have either.
// From 0039 the engines share a version line and must stay in step.
//
// The floor stops here. From 0040 a Postgres-only migration says so in its own
// name — `NNNN_pgonly_*.sql` — which is the replacement the previous version of
// this comment asked for: intent stated per file, instead of encoded in a
// number somebody has to remember to raise.
const parityFloor = 39

// pgOnlyRE marks a migration that deliberately has no SQLite counterpart,
// because it does something SQLite cannot do at all. Row-level security is the
// whole category so far.
var pgOnlyRE = regexp.MustCompile(`^\d{4}_pgonly_`)

var versionRE = regexp.MustCompile(`^(\d{4})_.*\.sql$`)

func versionsIn(t *testing.T, dir string) map[int]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	out := map[int]string{}
	for _, e := range entries {
		m := versionRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		v, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("bad version in %s: %v", e.Name(), err)
		}
		if prev, dup := out[v]; dup {
			t.Errorf("%s: version %d used twice (%s and %s)", dir, v, prev, e.Name())
		}
		out[v] = e.Name()
	}
	return out
}

// TestMigrationParity is the standing cost of maintaining two backends, made
// mechanical. A schema change ships as the same-numbered file in both
// directories, or this fails — which is a great deal cheaper than finding out
// when a Postgres install hits a column SQLite has and it does not.
func TestMigrationParity(t *testing.T) {
	sqliteDir := filepath.Join("sqlstore", "migrations")
	pgDir := filepath.Join("postgres", "migrations")

	sq := versionsIn(t, sqliteDir)
	pg := versionsIn(t, pgDir)

	var missingInPG, missingInSQLite []int
	for v := range sq {
		if v < parityFloor {
			continue
		}
		if _, ok := pg[v]; !ok {
			missingInPG = append(missingInPG, v)
		}
	}
	for v, name := range pg {
		if v < parityFloor || pgOnlyRE.MatchString(name) {
			continue
		}
		if _, ok := sq[v]; !ok {
			missingInSQLite = append(missingInSQLite, v)
		}
	}
	sort.Ints(missingInPG)
	sort.Ints(missingInSQLite)

	for _, v := range missingInPG {
		t.Errorf("migration %d (%s) has no Postgres counterpart in %s", v, sq[v], pgDir)
	}
	for _, v := range missingInSQLite {
		t.Errorf("migration %d (%s) has no SQLite counterpart in %s", v, pg[v], sqliteDir)
	}

	// Same number AND same name. Two files both called 0037 that do different
	// things is the failure this is really guarding against — it is how the
	// schemas drift while every count still matches.
	for v, name := range sq {
		if v < parityFloor {
			continue
		}
		if other, ok := pg[v]; ok && other != name {
			t.Errorf("migration %d is %q on SQLite and %q on Postgres — "+
				"a shared version must be the same change", v, name, other)
		}
	}

	// A floor, so a directory that loses its files cannot make this vacuous.
	if len(sq) < 34 {
		t.Fatalf("only %d SQLite migrations found; the test is not reading the directory", len(sq))
	}
}
