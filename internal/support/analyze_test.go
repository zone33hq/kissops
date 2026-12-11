// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func parsedWith(t *testing.T, files map[string]any) *Parsed {
	t.Helper()
	p := &Parsed{Manifest: testManifest(), Files: map[string][]byte{}}
	for name, v := range files {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		p.Files[name] = body
	}
	return p
}

func findingFor(r Report, rule string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return f, true
		}
	}
	return Finding{}, false
}

func TestAnalyzeRunsEveryRuleEvenWithAnEmptyBundle(t *testing.T) {
	r := Analyze(&Parsed{Manifest: testManifest(), Files: map[string][]byte{}}, time.Now())
	if len(r.Findings) != len(Rules()) {
		t.Fatalf("got %d findings, want one per rule (%d)", len(r.Findings), len(Rules()))
	}
}

func TestMigrationGapFires(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"migrations.json": map[string]any{"embedded": []int{1, 2, 3}, "applied": []int{1, 3}, "missing": []int{2}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "migration_gap")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing migration_gap", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a failing rule must say what is wrong and what to do")
	}
}

func TestMigrationGapStaysQuietWhenThereIsNone(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"migrations.json": map[string]any{"embedded": []int{1, 2}, "applied": []int{1, 2}, "missing": []int{}},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "migration_gap")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok", f.Status)
	}
}

func TestDBPoolWaitFailsOnASecondMeanWait(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "sqlite", "max_open_conns": 1, "wait_count": 12, "wait_duration_ms": 15000},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "db_pool_wait")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want failing — 1.25s per request is a pool that is not keeping up", f)
	}
	if f.Remedy == "" {
		t.Fatal("a failing rule must say what to do")
	}
}

func TestDBPoolWaitWarnsOnAMaterialMeanWait(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "sqlite", "max_open_conns": 1, "wait_count": 12, "wait_duration_ms": 3000},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "db_pool_wait")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning — a 250ms mean wait is a stall a person can feel", f)
	}
	if f.Remedy == "" {
		t.Fatal("a warning rule must say what to do")
	}
}

// Totals are cumulative for the life of the pool, so none of these may fail
// on volume: six sub-millisecond handoffs at boot (the first false alarm),
// the SQLite test instance ten minutes after a deploy on 2026-10-07 (the
// second: 7,009 waits, 11s in total, 1.6ms each), and a long-lived box with a
// huge total of sub-millisecond waits.
func TestDBPoolWaitIgnoresCumulativeTotals(t *testing.T) {
	for _, tc := range []struct{ count, ms int }{{6, 0}, {7009, 11073}, {1_777_000, 120_000}} {
		p := parsedWith(t, map[string]any{
			"storage.json": map[string]any{"dialect": "sqlite", "max_open_conns": 1, "wait_count": tc.count, "wait_duration_ms": tc.ms},
		})
		f, ok := findingFor(Analyze(p, time.Now()), "db_pool_wait")
		if !ok || f.Status != StatusOK {
			t.Errorf("%d waits / %dms: finding = %+v, want ok", tc.count, tc.ms, f)
		}
		if f.Remedy != "" {
			t.Errorf("%d waits / %dms: Remedy = %q, want none", tc.count, tc.ms, f.Remedy)
		}
		if !strings.Contains(f.Detail, fmt.Sprintf("%d requests", tc.count)) {
			t.Errorf("Detail = %q, want it to still report the wait count", f.Detail)
		}
	}
}

// A one-shot command's pool was opened seconds before collection; whatever
// its counters hold describes the bundle command, not the server.
func TestDBPoolWaitIsUnknownForACLIBundle(t *testing.T) {
	m := testManifest()
	m.Source = "cli"
	p := &Parsed{Manifest: m, Files: map[string][]byte{
		"storage.json": []byte(`{"dialect":"sqlite","max_open_conns":1,"wait_count":3,"wait_duration_ms":40000}`),
	}}
	f, ok := findingFor(Analyze(p, time.Now()), "db_pool_wait")
	if !ok || f.Status != StatusUnknown {
		t.Fatalf("finding = %+v, want unknown — a CLI pool's wait counters say nothing about the server's", f)
	}
	if f.Detail == "" {
		t.Fatal("an unevaluated rule must say why, or an operator cannot tell it from a pass")
	}
}

func TestPruneStallFires(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "fields": map[string]int64{"duration_ms": 145000, "rows_pruned": 313000}},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "prune_stall")
	if !ok || f.Status == StatusOK {
		t.Fatalf("finding = %+v, want prune_stall to fire", f)
	}
}

// TestEmptyBundleReportsNothingAsOK is the regression test for the defect
// StatusUnknown was added for.
//
// A degraded bundle — one collected on a box whose application never started
// — contains none of the database files, so every rule that reads one had no
// input at all. Under the old contract ("absent input → StatusOK") the
// checks.json inside that bundle said all seven rules passed: the operator
// hands the vendor a file asserting the install is healthy, on the one box
// this feature exists for.
//
// Not one rule may report StatusOK against an empty bundle.
func TestEmptyBundleReportsNothingAsOK(t *testing.T) {
	m := testManifest()
	m.Degraded = true
	r := Analyze(&Parsed{Manifest: m, Files: map[string][]byte{}}, time.Now())

	for _, f := range r.Findings {
		if f.Status == StatusOK {
			t.Errorf("rule %q reports ok against a bundle with no files at all", f.Rule)
		}
		if f.Status == StatusUnknown && f.Detail == "" {
			t.Errorf("rule %q is unknown with no Detail — an operator cannot tell that from a pass", f.Rule)
		}
	}
}

// TestAppBuildFailsOnADegradedManifest pins the visible half of the fix: the
// bundle itself must record that collection was degraded, not just the
// terminal that ran the command.
func TestAppBuildFailsOnADegradedManifest(t *testing.T) {
	m := testManifest()
	m.Degraded = true
	f, ok := findingFor(Analyze(&Parsed{Manifest: m, Files: map[string][]byte{}}, time.Now()), "app_build")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing app_build", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a failing rule must say what is wrong and what to do")
	}
	if !strings.Contains(f.Remedy, "terminal") && !strings.Contains(f.Remedy, "log") {
		t.Fatalf("the remedy must point at where the reason actually is: %q", f.Remedy)
	}
}

// TestAppBuildPassesOnAHealthyManifest is the negative case, and also pins
// backward compatibility: a bundle written before Manifest.Degraded existed
// decodes the field as false, which is the right answer for one that was
// written at all.
func TestAppBuildPassesOnAHealthyManifest(t *testing.T) {
	f, ok := findingFor(Analyze(&Parsed{Manifest: testManifest(), Files: map[string][]byte{}}, time.Now()), "app_build")
	if !ok || f.Status != StatusOK {
		t.Fatalf("finding = %+v, want a passing app_build", f)
	}
}

// TestAppBuildDoesNotClaimMissingFilesThatArePresent covers the state nobody
// wrote a test for, which is why it shipped: LoadConfig failed but app.Build
// then succeeded.
//
// A short COOKIE_SECRET on a perfectly healthy database is that state. The
// install will not start, so Manifest.Degraded is true — but storage opened,
// every collector ran, and the bundle carries migrations.json, schema.json
// and storage.json. The single Degraded bool made app_build assert "no
// migration state, no schema, no storage statistics … every rule that reads
// one of those is unknown below" three lines above migration_gap reporting
// ok against those very files.
//
// It erred safe, but a bundle contradicting itself is the same class of
// untruth as a degraded bundle claiming seven passes.
func TestAppBuildDoesNotClaimMissingFilesThatArePresent(t *testing.T) {
	m := testManifest()
	m.Degraded = true
	p := parsedWith(t, map[string]any{
		"migrations.json": map[string]any{"embedded": []int{1, 2}, "applied": []int{1, 2}, "missing": []int{}},
		"storage.json":    map[string]any{"dialect": "sqlite", "integrity_check": "ok", "wait_count": 0},
	})
	p.Manifest = m

	r := Analyze(p, time.Now())
	f, ok := findingFor(r, "app_build")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing app_build — the install still will not start", f)
	}
	for _, lie := range []string{"no migration state", "no schema", "no storage statistics", "did not start"} {
		if strings.Contains(f.Detail, lie) {
			t.Errorf("app_build detail claims %q, but this bundle carries migrations.json and storage.json:\n  %s", lie, f.Detail)
		}
	}
	if f.Remedy == "" {
		t.Error("a failing rule must say what to do")
	}

	// The contradiction, stated as the assertion: whatever app_build says,
	// the rules reading those files did evaluate them and did pass.
	for _, rule := range []string{"migration_gap", "volume_perms"} {
		g, ok := findingFor(r, rule)
		if !ok || g.Status != StatusOK {
			t.Fatalf("%s = %+v, want ok — its input is in this bundle", rule, g)
		}
	}
}

// TestUnknownIsNotAFailure keeps Failed() honest in the other direction. A
// rule that never ran has observed nothing, and a bundle from an older build
// that predates one of today's files must not make every check exit 1.
func TestUnknownIsNotAFailure(t *testing.T) {
	r := Report{Findings: []Finding{
		{Rule: "migration_gap", Status: StatusUnknown, Detail: "not evaluated"},
		{Rule: "schema_drift", Status: StatusOK},
		{Rule: "clock_skew", Status: StatusWarn},
	}}
	if r.Failed() {
		t.Fatal("Failed() = true — unknown means not measured, not broken")
	}
	r.Findings = append(r.Findings, Finding{Rule: "app_build", Status: StatusFail})
	if !r.Failed() {
		t.Fatal("Failed() = false with a StatusFail finding present")
	}
}
