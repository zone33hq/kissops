// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// orgFromCtx is the tenant scope a call ran under, "" when unscoped.
func orgFromCtx(ctx context.Context) domain.OrgID {
	org, _ := tenant.From(ctx)
	return org
}

// fakeOrgLister is a domain.MetaStore that only answers ListOrgIDs; every other
// method panics, so a change that makes the backfill reach for more of the
// store fails loudly here instead of silently widening its dependencies.
type fakeOrgLister struct {
	domain.MetaStore
	orgs []domain.OrgID
}

func (f *fakeOrgLister) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return f.orgs, nil
}

// fakeBackfiller records which orgs were recomputed, and reports a rollup as
// empty until it is.
type fakeBackfiller struct {
	filled    map[domain.OrgID]bool
	recompute []domain.OrgID
	checkErr  error
	rollupErr error
}

func (f *fakeBackfiller) HasPingRollup(_ context.Context, orgID domain.OrgID) (bool, error) {
	if f.checkErr != nil {
		return false, f.checkErr
	}
	return f.filled[orgID], nil
}

// RollupPingsBetween has no org argument by design — the statement groups by
// org_id and relies on the context's tenant scope — so the fake records the
// scope it was called under, which is the thing worth asserting.
func (f *fakeBackfiller) RollupPingsBetween(ctx context.Context, _, _ time.Time) error {
	if f.rollupErr != nil {
		return f.rollupErr
	}
	f.recompute = append(f.recompute, orgFromCtx(ctx))
	return nil
}

func (f *fakeBackfiller) UptimeWindowsForOrg(context.Context, domain.OrgID, time.Time, time.Time) (map[domain.PingMonitorID]domain.UptimeWindow, error) {
	return map[domain.PingMonitorID]domain.UptimeWindow{"m1": {OKs: 10}}, nil
}

func TestBackfillPingRollupsSkipsOrgsThatAlreadyHaveOne(t *testing.T) {
	meta := &fakeOrgLister{orgs: []domain.OrgID{"o1", "o2", "o3"}}
	f := &fakeBackfiller{filled: map[domain.OrgID]bool{"o2": true}}

	BackfillPingRollups(context.Background(), meta, f)

	if len(f.recompute) != 2 || f.recompute[0] != "o1" || f.recompute[1] != "o3" {
		t.Fatalf("recomputed %v, want [o1 o3] — o2 already had a rollup", f.recompute)
	}
}

func TestBackfillPingRollupsScopesEachOrg(t *testing.T) {
	meta := &fakeOrgLister{orgs: []domain.OrgID{"o1", "o2"}}
	f := &fakeBackfiller{filled: map[domain.OrgID]bool{}}

	BackfillPingRollups(context.Background(), meta, f)

	// Each recompute must run under its own org's scope: unscoped, row-level
	// security matches no rows and the backfill silently does nothing.
	for i, got := range f.recompute {
		if got == "" {
			t.Errorf("recompute %d ran with no tenant scope", i)
		}
	}
	if len(f.recompute) != 2 {
		t.Fatalf("recomputed %v, want both orgs", f.recompute)
	}
}

func TestBackfillPingRollupsSurvivesOneOrgFailing(t *testing.T) {
	meta := &fakeOrgLister{orgs: []domain.OrgID{"o1"}}
	f := &fakeBackfiller{filled: map[domain.OrgID]bool{}, rollupErr: context.DeadlineExceeded}

	// A failed backfill of historical numbers must not stop the instance from
	// booting; it logs and moves on.
	BackfillPingRollups(context.Background(), meta, f)
}
