// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/probes"
	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/support/collect"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// TestServerSourcedHeartbeatRules is the first end-to-end run of the four
// worker-heartbeat rules — prune_stall, db_pool_wait, clock_skew,
// worker_silent — against a bundle actually collected the way
// internal/app/server.go's supportBundleBuilder collects one: DB and
// Profiles from a real container, Source "server". Every prior bundle ever
// produced came from the one-shot CLI, which starts no workers, so these
// four rules have only ever met synthetic fixtures until now.
//
// It runs "fresh boot" before "workers have ticked", in that order, in one
// Test function with no t.Parallel anywhere in this package: selfstat's
// heartbeat map is a process-global var with no reset hook reachable from
// outside package selfstat, so the fresh case must observe it before
// anything in this test binary writes to it. That makes the fresh-boot
// subtest valid under a plain `go test` (the only invocation this repo's
// tooling uses) but not under `-count=2` or higher in one process, where the
// first iteration's ticks leak into the second iteration's "fresh" read —
// there is no exported way to clear selfstat's state to fix that from here.
func TestServerSourcedHeartbeatRules(t *testing.T) {
	t.Run("fresh boot, no worker has ticked", func(t *testing.T) {
		fx := apptest.New(t)

		// Deterministic "2 seconds since process start" regardless of how
		// long this test binary itself has been running (the actual wall
		// clock uptime of the `go test` process is whatever the rest of the
		// suite happened to take, not a fact this test should depend on).
		now := func() time.Time { return selfstat.StartedAt().Add(2 * time.Second) }

		report := buildAndAnalyze(t, fx, now)
		got := statusesOf(t, report)
		t.Logf("fresh-boot verdicts: prune_stall=%s db_pool_wait=%s clock_skew=%s worker_silent=%s",
			got["prune_stall"], got["db_pool_wait"], got["clock_skew"], got["worker_silent"])

		want := map[string]support.Status{
			// No pruner heartbeat exists yet to measure a duration from.
			"prune_stall": support.StatusUnknown,
			// A pool nothing has contended for zero-values wait_count.
			"db_pool_wait": support.StatusOK,
			// No dated heartbeat exists to compare against the bundle's own
			// timestamp.
			"clock_skew": support.StatusUnknown,
			// Nothing has had the ~2 minutes every worker needs for its
			// first pass (internal/app/workers.go: escalator 10s, evaluator
			// 15s, uptime 30s, pruner 60s). This is the fix under test: it
			// used to be StatusWarn here, on every single fresh boot.
			"worker_silent": support.StatusUnknown,
		}
		assertStatuses(t, report, want)

		f := findingFor(t, report, "worker_silent")
		if f.Remedy != "" {
			t.Fatalf("worker_silent Remedy = %q, want none — nothing has had a chance to be stuck yet", f.Remedy)
		}
	})

	t.Run("workers have ticked once", func(t *testing.T) {
		fx := apptest.New(t)
		ctx := context.Background()

		fx.TickPruner()
		fx.TickEscalator()
		fx.TickEvaluator()
		// apptest wires no uptime prober (nothing in the fixture needs
		// probes.Uptime.Run started as a goroutine), so its Tick is driven
		// directly here, exactly as internal/probes/uptime_selfstat_test.go
		// does: a real Tick against the fixture's real container, not a
		// synthetic selfstat.Beat call.
		probes.NewUptime(fx.C.Meta, fx.C.Bus, time.Minute, 2).Tick(ctx)

		// worker_silent's staleness check treats a beat with no usable
		// period_ms (absent or <= 0) as unmonitored, not healthy-by-default —
		// see internal/support/rules.go. internal/apptest/app.go:143-144
		// constructs this fixture's evaluator and escalator with period 0,
		// so driving them through TickEvaluator/TickEscalator above records
		// period_ms: 0 for both, and this end-to-end case exercises the
		// staleness path for pruner and uptime only. That is deliberately
		// not fixed by widening apptest: three other unmerged branches build
		// on this exact fixture surface, and the same reasoning has already
		// governed two prior decisions on this branch not to touch it.
		// Evaluator and escalator's period_ms plumbing is covered instead by
		// internal/support/rules_test.go's synthetic-bundle rule tests and by
		// selfstat/wiring_test.go's TestWorkersBeat, which drives each
		// worker's real Tick with its own distinct non-zero period and pins
		// the exact value that reaches the beat. This assertion documents
		// that scope rather than silently relying on it.
		periodMS := map[string]int64{}
		for _, b := range selfstat.Beats() {
			periodMS[b.Name] = b.Fields["period_ms"]
		}
		wantUsable := map[string]bool{"pruner": true, "uptime": true, "evaluator": false, "escalator": false}
		for name, want := range wantUsable {
			if got := periodMS[name] > 0; got != want {
				t.Errorf("worker %q period_ms usable = %v, want %v (period_ms=%d) — this test's staleness coverage no longer matches its documented scope",
					name, got, want, periodMS[name])
			}
		}

		report := buildAndAnalyze(t, fx, nil)
		got := statusesOf(t, report)
		t.Logf("all-ticked verdicts: prune_stall=%s db_pool_wait=%s clock_skew=%s worker_silent=%s",
			got["prune_stall"], got["db_pool_wait"], got["clock_skew"], got["worker_silent"])

		want := map[string]support.Status{
			"prune_stall":   support.StatusOK,
			"db_pool_wait":  support.StatusOK,
			"clock_skew":    support.StatusOK,
			"worker_silent": support.StatusOK,
		}
		assertStatuses(t, report, want)
	})
}

// buildAndAnalyze assembles collect.Deps the way
// internal/app/server.go's supportBundleBuilder does for a real download
// (DB, Profiles and Dialect from the live container, Source "server",
// Degraded false), builds the bundle, and returns the checks.json it
// embeds — the same bytes a real download would ship, not a report this
// test computed independently.
func buildAndAnalyze(t *testing.T, fx *apptest.App, now func() time.Time) support.Report {
	t.Helper()
	ctx := context.Background()
	d := collect.Deps{
		Build:      support.Generator{Version: "test", Commit: "test", BuildTime: "test"},
		DeployMode: "self_hosted",
		Dialect:    string(fx.Dialect),
		InstallID:  "server-sourced-test",
		Environ:    []string{"DEPLOY_MODE=self_hosted"},
		DB:         fx.C.Stores.DB,
		Profiles:   fx.C.Meta,
		Now:        now,
	}
	files, _, failures := collect.Build(ctx, d, "server", false)
	if len(failures) != 0 {
		t.Fatalf("collector failures: %+v", failures)
	}
	body, ok := files["checks.json"]
	if !ok {
		t.Fatal("bundle carries no checks.json")
	}
	var report support.Report
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("unmarshal checks.json: %v", err)
	}
	return report
}

func findingFor(t *testing.T, r support.Report, rule string) support.Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule {
			return f
		}
	}
	t.Fatalf("no finding for rule %q in %+v", rule, r)
	return support.Finding{}
}

func statusesOf(t *testing.T, r support.Report) map[string]support.Status {
	t.Helper()
	out := make(map[string]support.Status, len(r.Findings))
	for _, f := range r.Findings {
		out[f.Rule] = f.Status
	}
	return out
}

func assertStatuses(t *testing.T, r support.Report, want map[string]support.Status) {
	t.Helper()
	for rule, status := range want {
		f := findingFor(t, r, rule)
		if f.Status != status {
			t.Errorf("%s = %+v, want status %s", rule, f, status)
		}
	}
}
