// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package selfstat_test holds the cross-package wiring test: it drives the
// four real workers and asserts they still beat under the names the support
// analyzer's rules match on.
//
// It lives here rather than in internal/app because the coupling it guards is
// selfstat's, not the server's: a heartbeat name is a string shared between a
// worker and a rule in internal/support, with a compiler that checks neither.
// An external test package may import packages that import selfstat, so this
// costs the production dependency graph nothing.
package selfstat_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/probes"
	"github.com/zone33hq/kissops/internal/retention"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// errListOrgs is returned by every fake below. Each worker's Tick lists orgs
// first and returns early when that fails — before touching a store, a
// notifier or the network — and the beat is deferred at the top of the
// function, so this one error drives a complete pass through the code path
// that matters here without a database.
var errListOrgs = errors.New("wiring test: list orgs")

// The three meta fakes embed the interface they satisfy rather than
// implementing it. The embedded interface is nil, so any method other than
// the overridden ListOrgIDs panics loudly if a future Tick starts calling it
// before its early return — which is the behaviour we want, not silence.
type evaluatorMeta struct{ alerting.AlertMeta }

func (evaluatorMeta) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return nil, errListOrgs
}

type escalatorMeta struct{ alerting.EscalatorMeta }

func (escalatorMeta) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return nil, errListOrgs
}

type monitorSource struct{ probes.MonitorSource }

func (monitorSource) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return nil, errListOrgs
}

type orgSource struct{}

func (orgSource) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return nil, errListOrgs
}

// TestWorkersBeat pins the four heartbeat names the analyzer rules match on.
//
// It drives each worker's real Tick and looks for the beat, because the
// previous version of this test could not fail. It grepped the tree for
// `selfstat.Beat(` and asserted the four names appeared — and its own source
// contained all four needles and the literal it searched for, so grep always
// matched the test file itself. Every heartbeat call could have been deleted
// from all four workers and it would still have passed, while its comment
// claimed to pin them.
//
// Renaming a heartbeat without renaming the matching rule in
// internal/support/rules.go makes that rule silently never fire: no error, no
// failing test, just a diagnosis that stops being produced. That is what this
// test exists to prevent, so it has to observe the name that actually reaches
// selfstat.
func TestWorkersBeat(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 9, 12, 14, 30, 0, 0, time.UTC)

	// Each worker below is driven with its own distinct, non-zero period
	// (chosen to be unmistakable from one another, not from production's
	// real values) so the assertion after the drive can pin that the value
	// in scope at the call site is the value that reaches the beat. Nil
	// dependencies below (trigger deps, notifier registry, event bus, prune
	// store, policy source) are never reached: each Tick returns at its
	// ListOrgIDs error, after the deferred beat is armed.
	wantPeriodMS := map[string]int64{
		"evaluator": 30_000,
		"escalator": 10_000,
		"pruner":    86_400_000,
		// Uptime.interval is clamped to a 60s floor in NewUptime regardless
		// of what is passed in, so 1s here still asserts 60_000 below — that
		// clamp is the value that actually reaches selfstat, and pinning
		// the input as if it passed through unmodified would be testing a
		// contract this constructor does not have.
		"uptime": 60_000,
	}
	drive := map[string]func(){
		"evaluator": func() {
			alerting.NewEvaluator(evaluatorMeta{}, nil, time.Duration(wantPeriodMS["evaluator"])*time.Millisecond).Tick(ctx, now)
		},
		"escalator": func() {
			alerting.NewEscalator(escalatorMeta{}, nil, time.Duration(wantPeriodMS["escalator"])*time.Millisecond, "").Tick(ctx, now)
		},
		"pruner": func() {
			retention.New(nil, nil, orgSource{}, time.Duration(wantPeriodMS["pruner"])*time.Millisecond).Tick(ctx, now)
		},
		"uptime": func() { probes.NewUptime(monitorSource{}, nil, time.Second, 1).Tick(ctx) },
	}

	for name, tick := range drive {
		tick()
		rec, ok := beatFor(name)
		if !ok {
			t.Errorf("no %q heartbeat after driving that worker — the matching analyzer rule can never fire", name)
			continue
		}
		// The pass ended in an error, so the beat has to carry a type. A
		// beat recorded only on the success path would leave worker_silent
		// warning about a worker that is running and failing, which is a
		// different and more dangerous kind of wrong.
		if rec.ErrType == "" {
			t.Errorf("%q beat has no ErrType although the pass ended in an error", name)
		}
		// worker_silent's staleness arm reads fields["period_ms"] back out
		// of the beat, and silently skips any worker that does not carry
		// one (backward compatibility with an older bundle). A worker added
		// later that forgets this field would not fail loudly — it would
		// just never be checked for staleness — so this pins the value
		// itself, not just its presence.
		if got := rec.Fields["period_ms"]; got != wantPeriodMS[name] {
			t.Errorf("%q beat period_ms = %d, want %d — worker_silent's staleness check silently skips a beat with no period, so this must actually be wired, not just present", name, got, wantPeriodMS[name])
		}
	}
}

func beatFor(name string) (selfstat.BeatRecord, bool) {
	for _, b := range selfstat.Beats() {
		if b.Name == name {
			return b, true
		}
	}
	return selfstat.BeatRecord{}, false
}
