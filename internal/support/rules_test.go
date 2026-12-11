// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSchemaDriftFiresWhenTheDatabaseIsAheadOfTheBinary(t *testing.T) {
	// A rollback: the binary embeds up to migration 2, but the database
	// recorded 3 as applied — code older than data.
	p := parsedWith(t, map[string]any{
		"migrations.json": map[string]any{"embedded": []int{1, 2}, "applied": []int{1, 2, 3}, "missing": []int{}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "schema_drift")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing schema_drift", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a failing rule must say what is wrong and what to do")
	}
}

func TestSchemaDriftStaysQuietWhenTheBinaryIsCurrent(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"migrations.json": map[string]any{"embedded": []int{1, 2, 3}, "applied": []int{1, 2}, "missing": []int{}},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "schema_drift")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok", f.Status)
	}
}

func TestPruneStallWarnsWithARemedyBelowTheFailThreshold(t *testing.T) {
	// Below the 30s Fail threshold but above the 5s Warn one.
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "fields": map[string]int64{"duration_ms": 8000, "rows_pruned": 40000}},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "prune_stall")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning prune_stall", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a warning rule must say what is wrong and what to do")
	}
}

// TestPruneStallFailsOnSQLiteAboveThirtySeconds pins today's behaviour on the
// engine the rule was written for: SQLite holds the single connection for the
// whole statement, so a 45s pass is still a FAIL with the SQLite remedy text.
func TestPruneStallFailsOnSQLiteAboveThirtySeconds(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "sqlite"},
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "fields": map[string]int64{"duration_ms": 45000, "rows_pruned": 40000}},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "prune_stall")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing prune_stall", f)
	}
	if !strings.Contains(f.Remedy, "SQLite") {
		t.Fatalf("Remedy = %q, want the SQLite remedy text", f.Remedy)
	}
}

// TestPruneStallWarnsOnPostgresAboveThirtySeconds is the dialect-aware fix: a
// long pass on Postgres (now including partition drops) blocks nothing, so
// the same duration that FAILs on SQLite only WARNs here, with a Postgres-
// specific remedy pointing at the pruner heartbeat's own fields rather than
// talking about the single SQLite connection.
func TestPruneStallWarnsOnPostgresAboveThirtySeconds(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "postgres"},
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "fields": map[string]int64{"duration_ms": 45000, "rows_pruned": 40000, "partitions_dropped": 12}},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "prune_stall")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning prune_stall on Postgres, not a FAIL", f)
	}
	if strings.Contains(f.Remedy, "SQLite") {
		t.Fatalf("Remedy = %q, must not use the SQLite remedy text on Postgres", f.Remedy)
	}
	if !strings.Contains(f.Remedy, "partitions_dropped") || !strings.Contains(f.Remedy, "rows_pruned") {
		t.Fatalf("Remedy = %q, want it to point at the pruner heartbeat's partitions_dropped and rows_pruned", f.Remedy)
	}
}

// TestPruneStallStaysQuietWithoutAStorageFile guards unknown/missing dialect:
// without storage.json to say otherwise, a bundle must keep today's (SQLite-
// shaped) behaviour exactly, not silently switch to the lenient Postgres one.
func TestPruneStallStaysQuietWithoutAStorageFile(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "fields": map[string]int64{"duration_ms": 45000, "rows_pruned": 40000}},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "prune_stall")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing prune_stall — no storage.json means dialect is unknown, which keeps today's SQLite-shaped behaviour", f)
	}
	if !strings.Contains(f.Remedy, "SQLite") {
		t.Fatalf("Remedy = %q, want the SQLite remedy text when dialect is unknown", f.Remedy)
	}
}

func TestVolumePermsFiresWhenIntegrityCheckFails(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "sqlite", "integrity_check": "*** in database main ***\npage 12 is never used"},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "volume_perms")
	if !ok || f.Status != StatusFail {
		t.Fatalf("finding = %+v, want a failing volume_perms", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a failing rule must say what is wrong and what to do")
	}
}

func TestVolumePermsStaysQuietWhenIntegrityCheckIsOK(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "sqlite", "integrity_check": "ok"},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "volume_perms")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok", f.Status)
	}
}

// TestVolumePermsIsUnknownWhenIntegrityCheckWasSkipped covers the live
// Instance page's storage.json: collectStorage sets integrity_check_skipped
// instead of running PRAGMA integrity_check, because that pragma scans the
// whole database on the single SQLite connection. This must never read as
// StatusOK — the page has no evidence either way, and an operator reading it
// has to be told to download the bundle to get a real answer.
func TestVolumePermsIsUnknownWhenIntegrityCheckWasSkipped(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"storage.json": map[string]any{"dialect": "sqlite", "integrity_check_skipped": true},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "volume_perms")
	if !ok || f.Status != StatusUnknown {
		t.Fatalf("finding = %+v, want unknown — integrity_check was skipped, not evaluated", f)
	}
	if !strings.Contains(f.Detail, "support bundle") {
		t.Fatalf("Detail = %q, want it to point the operator at downloading the support bundle", f.Detail)
	}
}

func TestClockSkewFiresWhenAWorkerBeatIsAfterTheBundleTimestamp(t *testing.T) {
	// testManifest's GeneratedAt is 2026-09-12 14:30:00 UTC. A worker beat
	// timestamped after the bundle itself was written is unambiguous: the
	// host clock moved.
	future := testManifest().GeneratedAt.Add(2 * time.Hour)
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "escalator", "at": future},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "clock_skew")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning clock_skew", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a warning rule must say what is wrong and what to do")
	}
}

func TestClockSkewStaysQuietWhenBeatsAreCloseToTheBundleTimestamp(t *testing.T) {
	near := testManifest().GeneratedAt.Add(-10 * time.Minute)
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "escalator", "at": near},
		}},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "clock_skew")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok", f.Status)
	}
}

// TestClockSkewStaysQuietForALongPeriodWorkerHoursOld is the regression case
// for fix round 1: the pruner ticks every 24h (internal/app/workers.go:31),
// so on a perfectly healthy box its last heartbeat is uniformly 0-24h in the
// past. The original rule applied a fixed one-hour "behind" tolerance to
// every worker regardless of period, so this exact input — nothing wrong,
// just a long-period worker whose last beat happens to be old — used to
// WARN "check the host clock and NTP" on roughly 23 out of 24 healthy
// bundles. A rule that cries wolf on a healthy system teaches operators to
// ignore the whole report, which is worse than not having the rule.
func TestClockSkewStaysQuietForALongPeriodWorkerHoursOld(t *testing.T) {
	old := testManifest().GeneratedAt.Add(-20 * time.Hour)
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "at": old},
		}},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "clock_skew")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok — a beat in the past is staleness, not skew; worker_silent already covers a beat that never arrives", f.Status)
	}
}

func TestWorkerSilentFiresWhenAHeartbeatIsMissing(t *testing.T) {
	// uptime never beat.
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "at": time.Now()},
			{"name": "escalator", "at": time.Now()},
			{"name": "evaluator", "at": time.Now()},
		}},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning worker_silent", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a warning rule must say what is wrong and what to do")
	}
}

// TestWorkerSilentDetailIsDeterministic guards the byte-comparability
// property bundle.go's Write relies on: two bundles taken seconds apart in
// the same state (e.g. a fresh boot, where all four workers are silent) must
// produce the same Detail string, not one that varies by map-iteration
// order.
func TestWorkerSilentDetailIsDeterministic(t *testing.T) {
	p := parsedWith(t, map[string]any{"logs.json": map[string]any{"workers": []map[string]any{}}})
	const want = `no heartbeat from: [escalator evaluator pruner uptime]`
	for i := 0; i < 20; i++ {
		f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
		if !ok || f.Status != StatusWarn {
			t.Fatalf("finding = %+v, want a warning worker_silent", f)
		}
		if f.Detail != want {
			t.Fatalf("Detail = %q, want %q (run %d)", f.Detail, want, i)
		}
	}
}

// TestWorkerSilentStaysUnknownOnAFreshBoot is the regression case for the
// starting signal that opened this task: a real bundle downloaded from a
// server started seconds earlier reported worker_silent: warn, because
// nothing had a chance to tick yet. An operator downloading a bundle right
// after a restart — the most common time to download one at all — would see
// a warning on every single healthy restart, which is the same
// cry-wolf failure clock_skew already had against its own 24h-period worker.
func TestWorkerSilentStaysUnknownOnAFreshBoot(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"logs.json":    map[string]any{"workers": []map[string]any{}},
		"runtime.json": map[string]any{"uptime_second": 2},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
	if !ok || f.Status != StatusUnknown {
		t.Fatalf("finding = %+v, want unknown — nothing has had a chance to beat yet, which is not evidence of anything stuck", f)
	}
	if f.Detail == "" {
		t.Fatal("an unknown rule must say what it could not evaluate, or it reads as a silent pass")
	}
	if f.Remedy != "" {
		t.Fatalf("Remedy = %q, want none — there is nothing an operator should act on yet", f.Remedy)
	}
}

// TestWorkerSilentFiresOnceThePastGraceWindowHasElapsed proves the grace
// period only defers the warning, it does not remove it: a process old
// enough that every worker's first pass is long overdue and still missing
// one is exactly the "stuck worker" this rule exists to catch.
func TestWorkerSilentFiresOnceThePastGraceWindowHasElapsed(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "at": time.Now()},
			{"name": "escalator", "at": time.Now()},
			{"name": "evaluator", "at": time.Now()},
		}},
		"runtime.json": map[string]any{"uptime_second": 3600},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning worker_silent — an hour of uptime is well past every worker's first-pass delay", f)
	}
	if f.Detail == "" || f.Remedy == "" {
		t.Fatal("a warning rule must say what is wrong and what to do")
	}
}

func TestWorkerSilentStaysQuietWhenAllFourHaveBeaten(t *testing.T) {
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "pruner", "at": time.Now()},
			{"name": "escalator", "at": time.Now()},
			{"name": "evaluator", "at": time.Now()},
			{"name": "uptime", "at": time.Now()},
		}},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "worker_silent")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok", f.Status)
	}
}

// TestWorkerSilentFiresOnAStaleHeartbeatButNotOnAHealthyLongPeriodWorker is
// the regression test for the defect that named this rule: presence was all
// it ever checked, so a worker that ticked once at boot and then hung read as
// healthy forever.
//
// The central assertion is the pruner's: a fixed staleness threshold would
// repeat clock_skew's own mistake in the opposite direction — a tolerance
// sized for the escalator's 10s period would false-fire on the pruner's 24h
// one, and this is exactly that shape of input. An hour-old pruner heartbeat
// is deep inside its 24h period and must not be named. The escalator, missing
// roughly 60 ticks of its 10s period, must be.
func TestWorkerSilentFiresOnAStaleHeartbeatButNotOnAHealthyLongPeriodWorker(t *testing.T) {
	base := testManifest().GeneratedAt
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "escalator", "at": base.Add(-10 * time.Minute), "fields": map[string]int64{"period_ms": 10000}},
			{"name": "pruner", "at": base.Add(-1 * time.Hour), "fields": map[string]int64{"period_ms": 86400000}},
			{"name": "evaluator", "at": base.Add(-20 * time.Second), "fields": map[string]int64{"period_ms": 30000}},
			{"name": "uptime", "at": base.Add(-30 * time.Second), "fields": map[string]int64{"period_ms": 60000}},
		}},
		// Well past the first-pass grace window, so Task 3's grace branch
		// cannot be the reason this test passes.
		"runtime.json": map[string]any{"uptime_second": 86400},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning worker_silent — escalator has missed roughly 60 ticks", f)
	}
	if !strings.Contains(f.Detail, "escalator") {
		t.Fatalf("Detail = %q, want it to name the stale escalator", f.Detail)
	}
	if strings.Contains(f.Detail, "pruner") {
		t.Fatalf("Detail = %q, must not name the pruner — one hour is well inside its 24h period", f.Detail)
	}
	if f.Remedy == "" {
		t.Fatal("a warning rule must say what to do")
	}
	if !strings.Contains(f.Remedy, "alert") {
		t.Fatalf("Remedy = %q, want it to say a stalled escalator means alerts stop reaching anyone", f.Remedy)
	}
}

// TestWorkerSilentSkipsStalenessWhenPeriodMsIsAbsent guards backward
// compatibility: a bundle produced by a previous build (or a worker not yet
// updated to record its period) carries no period_ms, and an old beat there
// must not start reading as a fault the moment the analyzer is upgraded.
func TestWorkerSilentSkipsStalenessWhenPeriodMsIsAbsent(t *testing.T) {
	base := testManifest().GeneratedAt
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			{"name": "escalator", "at": base.Add(-6 * time.Hour)},
			{"name": "pruner", "at": base.Add(-6 * time.Hour)},
			{"name": "evaluator", "at": base.Add(-6 * time.Hour)},
			{"name": "uptime", "at": base.Add(-6 * time.Hour)},
		}},
		"runtime.json": map[string]any{"uptime_second": 86400},
	})
	f, _ := findingFor(Analyze(p, time.Now()), "worker_silent")
	if f.Status != StatusOK {
		t.Fatalf("status = %s, want ok — no period_ms means no basis to judge staleness, so nothing should be flagged", f.Status)
	}
	// ...but the pass must say so. This bundle's four workers all last beat
	// six hours ago and the rule judged none of them; a bare StatusOK with an
	// empty Detail reads as "all four checked, all four healthy", which is
	// this rule's two earlier false-signal defects in the opposite direction.
	if f.Detail == "" {
		t.Fatal("Detail is empty — an operator cannot tell a rule that judged nothing from one that judged four workers and found them healthy")
	}
	for _, name := range []string{"escalator", "pruner", "evaluator", "uptime"} {
		if !strings.Contains(f.Detail, name) {
			t.Errorf("Detail = %q, want it to name %q as unjudged", f.Detail, name)
		}
	}
	if !strings.Contains(f.Detail, "period_ms") {
		t.Errorf("Detail = %q, want it to say why they could not be judged", f.Detail)
	}
}

// TestWorkerSilentNamesBothANeverBeatenWorkerAndASeparatelyStaleOne is the
// fix-round regression test for the two arms masking each other: the
// never-beat/grace branch used to return before the staleness arm ever ran,
// so a different worker that had beaten once and then gone stale was
// silently dropped from the Detail — undercounting which workers were
// actually broken, even though the overall Status was already StatusWarn
// either way. Here uptime never beats at all, and the escalator (a
// different worker) beat once and then went stale; both must be named in
// one finding, and pruner — healthy — must not be.
func TestWorkerSilentNamesBothANeverBeatenWorkerAndASeparatelyStaleOne(t *testing.T) {
	base := testManifest().GeneratedAt
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			// uptime is simply absent — never beat.
			{"name": "pruner", "at": base.Add(-1 * time.Hour), "fields": map[string]int64{"period_ms": 86400000}},
			{"name": "evaluator", "at": base.Add(-20 * time.Second), "fields": map[string]int64{"period_ms": 30000}},
			{"name": "escalator", "at": base.Add(-10 * time.Minute), "fields": map[string]int64{"period_ms": 10000}},
		}},
		// Well past the first-pass grace window, so the never-beat branch
		// reports uptime as genuinely stuck rather than merely young.
		"runtime.json": map[string]any{"uptime_second": 86400},
	})
	f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
	if !ok || f.Status != StatusWarn {
		t.Fatalf("finding = %+v, want a warning worker_silent — uptime never beat and escalator is separately stale", f)
	}
	if !strings.Contains(f.Detail, "uptime") {
		t.Fatalf("Detail = %q, want it to name the never-beaten uptime worker", f.Detail)
	}
	if !strings.Contains(f.Detail, "escalator") {
		t.Fatalf("Detail = %q, want it to also name the separately stale escalator — the never-beat branch must not mask it", f.Detail)
	}
	if strings.Contains(f.Detail, "pruner") {
		t.Fatalf("Detail = %q, must not name the healthy pruner", f.Detail)
	}
	if f.Remedy == "" {
		t.Fatal("a warning rule must say what to do")
	}
	if !strings.Contains(f.Remedy, "alert") {
		t.Fatalf("Remedy = %q, want it to say a stalled escalator means alerts stop reaching anyone", f.Remedy)
	}
}

// TestWorkerSilentStaleDetailIsSortedWithTwoStaleWorkers guards the
// byte-comparability property bundle.go's Write relies on (as
// TestWorkerSilentDetailIsDeterministic already does for the never-beat
// list) for the staleness list specifically: no existing test drove two
// simultaneously-stale workers, so sort.Slice's determinism there was
// correct by inspection but unguarded — a future edit dropping that sort
// would break byte-comparability silently rather than failing a test.
func TestWorkerSilentStaleDetailIsSortedWithTwoStaleWorkers(t *testing.T) {
	base := testManifest().GeneratedAt
	p := parsedWith(t, map[string]any{
		"logs.json": map[string]any{"workers": []map[string]any{
			// Named in reverse of sorted order, so an unsorted implementation
			// would emit them in this (wrong) order.
			{"name": "uptime", "at": base.Add(-1 * time.Hour), "fields": map[string]int64{"period_ms": 60000}},
			{"name": "escalator", "at": base.Add(-10 * time.Minute), "fields": map[string]int64{"period_ms": 10000}},
			{"name": "pruner", "at": base.Add(-1 * time.Hour), "fields": map[string]int64{"period_ms": 86400000}},
			{"name": "evaluator", "at": base.Add(-20 * time.Second), "fields": map[string]int64{"period_ms": 30000}},
		}},
		"runtime.json": map[string]any{"uptime_second": 86400},
	})
	const want = `stale heartbeat, no update in over 3x its own period: [escalator last beat 10m0s ago (period 10s) uptime last beat 1h0m0s ago (period 1m0s)]`
	for i := 0; i < 20; i++ {
		f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
		if !ok || f.Status != StatusWarn {
			t.Fatalf("finding = %+v, want a warning worker_silent (run %d)", f, i)
		}
		if f.Detail != want {
			t.Fatalf("Detail = %q, want %q (run %d)", f.Detail, want, i)
		}
	}
}

// TestWorkerSilentIsUnknownForACLIBundle guards both halves of the same
// short circuit.
//
// It must not warn: selfstat's heartbeat counters are process-local, and the
// one-shot support-bundle command runs no workers at all (StartWorkers only
// runs on the server path), so an absent heartbeat there is not evidence of
// anything.
//
// It must also not pass. StatusOK here was the second defect: the check
// printed worker_silent among "seven checks passed" on every CLI bundle,
// claiming a healthy worker fleet it had never looked at. The honest verdict
// for a rule that short-circuits before reading anything is StatusUnknown.
func TestWorkerSilentIsUnknownForACLIBundle(t *testing.T) {
	m := testManifest()
	m.Source = "cli"
	p := &Parsed{Manifest: m, Files: map[string][]byte{}}
	body, err := json.Marshal(map[string]any{"workers": []map[string]any{}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	p.Files["logs.json"] = body

	f, ok := findingFor(Analyze(p, time.Now()), "worker_silent")
	if !ok || f.Status != StatusUnknown {
		t.Fatalf("finding = %+v, want unknown — a CLI bundle runs no workers, so silence neither proves nor disproves anything", f)
	}
	if f.Detail == "" {
		t.Fatal("an unknown rule must say what it could not evaluate, or it reads as a silent pass")
	}
}
