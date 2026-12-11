// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestGuard_FloorsPerCategoryAndGrace(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	env := DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s", "KISSOPS_ARCHIVE_CATEGORIES": "access"})
	src := newMemSource()
	at := func(pid domain.ProjectID, cat string, ago time.Duration) {
		t0 := now.Add(-ago).Truncate(time.Hour)
		src.add(domain.HourPartition{OrgID: "o1", ProjectID: pid, Category: cat, Day: t0.Truncate(24 * time.Hour), Hour: t0.Hour()}, 1)
	}
	at("p1", "audit", 2*24*time.Hour)
	at("p2", "audit", 5*24*time.Hour)
	at("p1", "access", 20*24*time.Hour) // past 3d retention + 7d grace
	at("p1", "app", 40*24*time.Hour)    // app is not archived: no floor, ever
	g := &Guard{
		Source: src, Manifest: src,
		Projects:  memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1", "p2"}}},
		Resolver:  NewResolver(&memDestStore{}, env, nil),
		SealLag:   time.Hour,
		GraceDays: 7,
	}
	pol := domain.DefaultSelfHosted("o1", now) // audit 30d, access 3d
	floors, lost, err := g.Floors(ctx, "o1", pol, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(-5 * 24 * time.Hour).Truncate(time.Hour); !floors["audit"].Equal(want) {
		t.Fatalf("audit floor is the oldest across projects: got %v want %v", floors["audit"], want)
	}
	if _, ok := floors["access"]; ok {
		t.Fatalf("access floor past grace must not hold prune: %v", floors["access"])
	}
	// Lost hours = span from the floor to the retention cutoff (now - 3d).
	if len(lost) != 1 || lost[0].Category != "access" || lost[0].Hours != 17*24 {
		t.Fatalf("lost: %+v", lost)
	}
	if _, ok := floors["app"]; ok {
		t.Fatal("app is not archived and must have no floor")
	}
}

func TestGuard_SeekErrorFailsTheGuard(t *testing.T) {
	src := newMemSource()
	src.seekErr = context.DeadlineExceeded
	env := DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s"})
	g := &Guard{Source: src, Manifest: src, Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(&memDestStore{}, env, nil), SealLag: time.Hour, GraceDays: 7}
	if _, _, err := g.Floors(context.Background(), "o1", domain.DefaultSelfHosted("o1", time.Now()), time.Now()); err == nil {
		t.Fatal("guard must surface the seek error so the pruner can hold the log categories")
	}
}

// TestGuard_UnentitledOrgNoFloorsNoLost: a starter org's audit rows, 60 days
// old (past 30d retention + 7d grace), must not hold the prune and must not
// be reported lost (spec finding 1) — the unentitled org never had a floor
// to begin with.
func TestGuard_UnentitledOrgNoFloorsNoLost(t *testing.T) {
	src := newMemSource()
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	old := now.Add(-60 * 24 * time.Hour)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: old.Truncate(24 * time.Hour), Hour: old.Hour()}, 1)
	env := DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s"})
	g := &Guard{Source: src, Manifest: src, Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(&memDestStore{}, env, nil), SealLag: time.Hour, GraceDays: 7,
		Entitled: func(domain.OrgID) (bool, error) { return false, nil }}
	floors, lost, err := g.Floors(context.Background(), "o1", domain.DefaultSelfHosted("o1", now), now)
	if err != nil || len(floors) != 0 || len(lost) != 0 {
		t.Fatalf("unentitled org must get no floors and no lost report: floors=%v lost=%v err=%v", floors, lost, err)
	}
}

// TestGuard_EntitlementLookupErrorFailsClosed: a lookup error (e.g. a
// metadata-DB blip) must not be treated like "not entitled" — that returned
// (nil, nil, nil), which the pruner reads as "no floors, prune normally,"
// so an ENTITLED org's not-yet-archived hours get pruned on a single blip
// with no lost report. The guard must fail closed: return the error so the
// pruner's HoldLogs branch holds every log category this pass instead.
func TestGuard_EntitlementLookupErrorFailsClosed(t *testing.T) {
	g := &Guard{Source: newMemSource(), Manifest: newMemSource(), Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(&memDestStore{}, nil, nil), SealLag: time.Hour, GraceDays: 7,
		Entitled: func(domain.OrgID) (bool, error) { return false, errors.New("org lookup: db unavailable") }}
	floors, lost, err := g.Floors(context.Background(), "o1", domain.DefaultSelfHosted("o1", time.Now()), time.Now())
	if err == nil {
		t.Fatal("an entitlement lookup error must fail the guard closed, not look like 'not entitled'")
	}
	if floors != nil || lost != nil {
		t.Fatalf("no floors or lost report on a lookup error: floors=%v lost=%v", floors, lost)
	}
}

func TestGuard_NoDestinationNoFloors(t *testing.T) {
	g := &Guard{Source: newMemSource(), Manifest: newMemSource(), Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(&memDestStore{}, nil, nil), SealLag: time.Hour, GraceDays: 7}
	floors, lost, err := g.Floors(context.Background(), "o1", domain.DefaultSelfHosted("o1", time.Now()), time.Now())
	if err != nil || len(floors) != 0 || len(lost) != 0 {
		t.Fatalf("%v %v %v", floors, lost, err)
	}
}
