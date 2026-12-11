// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type recordingPruner struct{ got domain.RetentionPolicy }

func (r *recordingPruner) Prune(_ context.Context, p domain.RetentionPolicy, _ time.Time) (int64, error) {
	r.got = p
	return 0, nil
}
func (r *recordingPruner) Compact(context.Context, time.Time) (int64, error) { return 0, nil }
func (r *recordingPruner) DropExpiredPartitions(context.Context, map[string]int, map[string]time.Time, time.Time) (int, error) {
	return 0, nil
}

type onePolicy struct{ p domain.RetentionPolicy }

func (o onePolicy) GetRetentionPolicy(context.Context, domain.OrgID) (*domain.RetentionPolicy, error) {
	p := o.p
	return &p, nil
}

type oneOrg struct{}

func (oneOrg) ListOrgIDs(context.Context) ([]domain.OrgID, error) { return []domain.OrgID{"o1"}, nil }

type fixedGuard struct{ floors map[string]time.Time }

func (f fixedGuard) Floors(context.Context, domain.OrgID, domain.RetentionPolicy, time.Time) (map[string]time.Time, error) {
	return f.floors, nil
}

func TestPruner_PassesGuardFloorsIntoPolicy(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	store := &recordingPruner{}
	floor := now.Add(-40 * 24 * time.Hour)
	p := New(store, onePolicy{p: domain.DefaultSelfHosted("o1", now)}, oneOrg{}, time.Hour).
		WithGuard(fixedGuard{floors: map[string]time.Time{"audit": floor}})
	p.Tick(context.Background(), now)
	if got := store.got.ArchiveFloors["audit"]; !got.Equal(floor) {
		t.Fatalf("floor not passed: %+v", store.got.ArchiveFloors)
	}
	if store.got.OrgID != "o1" {
		t.Fatalf("org stamped: %q", store.got.OrgID)
	}
}

type failingGuard struct{}

func (failingGuard) Floors(context.Context, domain.OrgID, domain.RetentionPolicy, time.Time) (map[string]time.Time, error) {
	return nil, errors.New("statement timeout")
}

// TestPruner_GuardErrorHoldsOnlyLogs: a guard failure used to skip the whole
// org's prune — errors and metrics included — so a slow archive query made
// every table grow. It must hold the log categories and prune the rest.
func TestPruner_GuardErrorHoldsOnlyLogs(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	store := &recordingPruner{}
	p := New(store, onePolicy{p: domain.DefaultSelfHosted("o1", now)}, oneOrg{}, time.Hour).WithGuard(failingGuard{})
	p.Tick(context.Background(), now)
	if store.got.OrgID != "o1" {
		t.Fatal("prune was skipped: errors and metrics must still be pruned on a guard error")
	}
	for _, c := range []string{"app", "access", "audit"} {
		f, ok := store.got.ArchiveFloors[c]
		if !ok || !f.Equal(domain.HoldAll) {
			t.Fatalf("%s must be held on a guard error: %+v", c, store.got.ArchiveFloors)
		}
	}
}
