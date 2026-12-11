// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func recordDeploy(t *testing.T, m *MetaStore, org, proj, rel string, at time.Time) {
	t.Helper()
	d := &domain.Deploy{OrgID: domain.OrgID(org), ProjectID: domain.ProjectID(proj), Release: rel, DeployedAt: at}
	if err := m.RecordDeploy(context.Background(), d); err != nil {
		t.Fatalf("RecordDeploy: %v", err)
	}
	if d.ID == "" {
		t.Fatal("RecordDeploy left ID empty")
	}
}

func releaseNames(rs []domain.ProjectRelease) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Release
	}
	return out
}

func eqStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func withRelease(e *domain.ErrorEvent, rel string) *domain.ErrorEvent {
	e.Release = rel
	return e
}

func TestListProjectReleases_IncludesDeploys(t *testing.T) {
	es, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	recordDeploy(t, meta, "org_1", "p_1", "v1", now.Add(-time.Hour))
	got, err := es.ListProjectReleases(ctx, "org_1", "p_1", now.Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Release != "v1" || !got[0].FirstSeenAt.Equal(now.Add(-time.Hour)) {
		t.Fatalf("got %+v", got)
	}
}

func TestListProjectReleases_UnnamedDeploysAreDistinctMarkers(t *testing.T) {
	es, meta := newTestEventStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	recordDeploy(t, meta, "org_1", "p_1", "", now.Add(-3*time.Hour))
	recordDeploy(t, meta, "org_1", "p_1", "", now.Add(-2*time.Hour))
	got, err := es.ListProjectReleases(context.Background(), "org_1", "p_1", now.Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(got), []string{"deploy", "deploy"}) {
		t.Fatalf("got %v, want two \"deploy\" markers", releaseNames(got))
	}
	if !got[0].FirstSeenAt.After(got[1].FirstSeenAt) {
		t.Fatalf("not newest first: %+v", got)
	}
}

func TestListProjectReleases_DedupesKeepingEarliest(t *testing.T) {
	es, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	// Deploy earlier than the first error: the deploy time wins.
	recordDeploy(t, meta, "org_1", "p_1", "v1", now.Add(-5*time.Hour))
	if err := es.IngestError(ctx, withRelease(mkErrorEvent("e1", "g1", "x", now.Add(-4*time.Hour)), "v1")); err != nil {
		t.Fatal(err)
	}
	// Error earlier than the deploy call: the error time wins.
	recordDeploy(t, meta, "org_1", "p_1", "v2", now.Add(-1*time.Hour))
	if err := es.IngestError(ctx, withRelease(mkErrorEvent("e2", "g2", "y", now.Add(-2*time.Hour)), "v2")); err != nil {
		t.Fatal(err)
	}

	got, err := es.ListProjectReleases(ctx, "org_1", "p_1", now.Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(got), []string{"v2", "v1"}) {
		t.Fatalf("got %v", releaseNames(got))
	}
	if !got[0].FirstSeenAt.Equal(now.Add(-2 * time.Hour)) {
		t.Errorf("v2 at %v, want the earlier error time", got[0].FirstSeenAt)
	}
	if !got[1].FirstSeenAt.Equal(now.Add(-5 * time.Hour)) {
		t.Errorf("v1 at %v, want the earlier deploy time", got[1].FirstSeenAt)
	}
}

func TestListProjectReleases_SinceAndLimitAfterUnion(t *testing.T) {
	es, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	recordDeploy(t, meta, "org_1", "p_1", "too-old", now.Add(-48*time.Hour))
	recordDeploy(t, meta, "org_1", "p_1", "d1", now.Add(-5*time.Hour))
	recordDeploy(t, meta, "org_1", "p_1", "d2", now.Add(-3*time.Hour))
	if err := es.IngestError(ctx, withRelease(mkErrorEvent("e1", "g1", "x", now.Add(-4*time.Hour)), "e1rel")); err != nil {
		t.Fatal(err)
	}
	if err := es.IngestError(ctx, withRelease(mkErrorEvent("e2", "g2", "y", now.Add(-1*time.Hour)), "e2rel")); err != nil {
		t.Fatal(err)
	}

	since := now.Add(-24 * time.Hour)
	all, err := es.ListProjectReleases(ctx, "org_1", "p_1", since, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(all), []string{"e2rel", "d2", "e1rel", "d1"}) {
		t.Fatalf("all = %v", releaseNames(all))
	}
	two, err := es.ListProjectReleases(ctx, "org_1", "p_1", since, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(two), []string{"e2rel", "d2"}) {
		t.Fatalf("limit 2 = %v", releaseNames(two))
	}
}

// More error releases than the limit, and the oldest one also has a later
// deploy row. It sits outside the error query's top `limit`, yet must be
// listed at its error time and must not displace newer releases.
func TestListProjectReleases_OldErrorReleaseWithLaterDeployDoesNotDisplace(t *testing.T) {
	es, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	for i, rel := range []string{"old", "n1", "n2", "n3"} {
		ts := now.Add(time.Duration(-20+4*i) * time.Hour) // old -20h, n1 -16h, n2 -12h, n3 -8h
		if err := es.IngestError(ctx, withRelease(mkErrorEvent("e"+rel, "g"+rel, "x", ts), rel)); err != nil {
			t.Fatal(err)
		}
	}
	recordDeploy(t, meta, "org_1", "p_1", "old", now.Add(-1*time.Hour))

	got, err := es.ListProjectReleases(ctx, "org_1", "p_1", now.Add(-24*time.Hour), 3)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(got), []string{"n3", "n2", "n1"}) {
		t.Fatalf("limit 3 = %v, want [n3 n2 n1] (old at -20h must not displace)", releaseNames(got))
	}
	all, err := es.ListProjectReleases(ctx, "org_1", "p_1", now.Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 || all[3].Release != "old" || !all[3].FirstSeenAt.Equal(now.Add(-20*time.Hour)) {
		t.Fatalf("all = %+v, want old last at its error time", all)
	}
}

func TestListProjectReleases_DeploysNeverCrossTenantOrProject(t *testing.T) {
	es, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	if err := meta.CreateOrg(ctx, &domain.Org{ID: "org_2", Name: "y", Plan: "self_hosted", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := meta.CreateProject(ctx, &domain.Project{ID: "p_2", OrgID: "org_1", Slug: "api", Name: "api", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := meta.CreateProject(ctx, &domain.Project{ID: "p_x", OrgID: "org_2", Slug: "web", Name: "web", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	recordDeploy(t, meta, "org_1", "p_1", "mine", now.Add(-time.Hour))
	recordDeploy(t, meta, "org_1", "p_2", "other-project", now.Add(-time.Hour))
	recordDeploy(t, meta, "org_2", "p_x", "other-org", now.Add(-time.Hour))
	// Same project id under the wrong org must not match either.
	recordDeploy(t, meta, "org_2", "p_1", "other-org-same-project-id", now.Add(-time.Hour))

	got, err := es.ListProjectReleases(ctx, "org_1", "p_1", now.Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(got), []string{"mine"}) {
		t.Fatalf("got %v, want only [mine]", releaseNames(got))
	}
}

func TestExtendProjectSnooze(t *testing.T) {
	_, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	snoozed := func() *time.Time {
		p, err := meta.GetProject(ctx, "org_1", "p_1")
		if err != nil {
			t.Fatal(err)
		}
		return p.SnoozedUntil
	}

	if snoozed() != nil {
		t.Fatal("precondition: not snoozed")
	}
	if err := meta.ExtendProjectSnooze(ctx, "org_1", "p_1", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s := snoozed(); s == nil || !s.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("NULL -> set: got %v", s)
	}
	if err := meta.ExtendProjectSnooze(ctx, "org_1", "p_1", now.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s := snoozed(); s == nil || !s.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("later -> extended: got %v", s)
	}
	// An operator's 2h snooze must survive a 5m deploy snooze.
	if err := meta.SnoozeProject(ctx, "org_1", "p_1", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := meta.ExtendProjectSnooze(ctx, "org_1", "p_1", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s := snoozed(); s == nil || !s.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("earlier -> untouched: got %v", s)
	}
}

func TestExtendProjectSnooze_OtherOrgUntouched(t *testing.T) {
	_, meta := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	if err := meta.ExtendProjectSnooze(ctx, "org_other", "p_1", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	p, err := meta.GetProject(ctx, "org_1", "p_1")
	if err != nil {
		t.Fatal(err)
	}
	if p.SnoozedUntil != nil {
		t.Fatalf("wrong org snoozed the project: %v", p.SnoozedUntil)
	}
}

func TestListProjectReleases_SameReleaseManyDeploysListedOnceAtEarliest(t *testing.T) {
	es, meta := newTestEventStore(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	recordDeploy(t, meta, "org_1", "p_1", "v1", now.Add(-1*time.Hour))
	recordDeploy(t, meta, "org_1", "p_1", "v1", now.Add(-5*time.Hour))
	recordDeploy(t, meta, "org_1", "p_1", "v1", now.Add(-3*time.Hour))
	recordDeploy(t, meta, "org_1", "p_1", "", now.Add(-2*time.Hour))
	got, err := es.ListProjectReleases(context.Background(), "org_1", "p_1", now.Add(-24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !eqStrings(releaseNames(got), []string{"deploy", "v1"}) {
		t.Fatalf("got %+v", got)
	}
	if !got[0].Unnamed || got[1].Unnamed {
		t.Errorf("Unnamed flags wrong: %+v", got)
	}
	if !got[1].FirstSeenAt.Equal(now.Add(-5 * time.Hour)) {
		t.Errorf("v1 at %v, want the earliest deploy", got[1].FirstSeenAt)
	}
}
