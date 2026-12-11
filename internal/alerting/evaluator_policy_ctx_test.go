// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Mirror of the ingest-side guard: when the policy lookup is cancelled or
// times out, the evaluator learns nothing about which policy owns the alert.
// Opening it against the org default would page whoever that names. Skip
// instead — the trigger re-fires on the next tick, 30 seconds later.
func TestEvaluator_ContextErrorSkipsRatherThanRoutingToDefault(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"cancelled", context.Canceled},
		{"deadline exceeded", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := &fakeAlertMeta{
				orgIDs:           []domain.OrgID{"o1"},
				resolvePolicyErr: tc.err,
			}
			deps := &TriggerDeps{
				LatePings: &stubLatePings{mons: []domain.PingMonitor{
					{ID: "m1", OrgID: "o1", Kind: "cron", Name: "nightly"},
				}},
			}
			e := &Evaluator{Meta: meta, Triggers: deps, IDGen: func() string { return "al_seed" }}
			e.Tick(context.Background(), time.Now())

			if len(meta.open) != 0 {
				t.Fatalf("opened %d alerts on a cancelled policy lookup, want 0: %+v", len(meta.open), meta.open)
			}
		})
	}
}

// A non-context lookup failure keeps the original behaviour: fall back to the
// org default so a missing per-key policy never silently drops an alert.
func TestEvaluator_NonContextErrorStillFallsBackToDefault(t *testing.T) {
	meta := &fakeAlertMeta{
		orgIDs:           []domain.OrgID{"o1"},
		resolvePolicyErr: domain.ErrNotFound,
	}
	deps := &TriggerDeps{
		LatePings: &stubLatePings{mons: []domain.PingMonitor{
			{ID: "m1", OrgID: "o1", Kind: "cron", Name: "nightly"},
		}},
	}
	e := &Evaluator{Meta: meta, Triggers: deps, IDGen: func() string { return "al_seed" }}
	e.Tick(context.Background(), time.Now())

	if len(meta.open) != 1 {
		t.Fatalf("expected 1 open alert via the default policy, got %d", len(meta.open))
	}
	for _, a := range meta.open {
		if a.PolicyID != "ep_default" {
			t.Fatalf("PolicyID = %q, want ep_default", a.PolicyID)
		}
	}
}
