// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// hostSeen upserts a host report at `at`, failing the test on error.
func hostSeen(t *testing.T, a *apptest.App, ctx context.Context, org domain.OrgID, pid domain.ProjectID, agentID, hostname string, at time.Time) {
	t.Helper()
	if _, err := a.C.Meta.UpsertHostSeen(ctx, org, pid, agentID, hostname, at); err != nil {
		t.Fatalf("UpsertHostSeen %s: %v", agentID, err)
	}
}

func supersede(t *testing.T, a *apptest.App, ctx context.Context, org domain.OrgID, now time.Time) int {
	t.Helper()
	n, err := a.C.Meta.SupersedeSilentHosts(ctx, org, now)
	if err != nil {
		t.Fatalf("SupersedeSilentHosts: %v", err)
	}
	return n
}

func headIDs(t *testing.T, a *apptest.App, ctx context.Context, org domain.OrgID, pid domain.ProjectID) []string {
	t.Helper()
	v, err := a.C.Meta.ListProjectHosts(ctx, org, pid)
	if err != nil {
		t.Fatalf("ListProjectHosts: %v", err)
	}
	ids := make([]string, 0, len(v.Hosts))
	for _, h := range v.Hosts {
		ids = append(ids, h.AgentID)
	}
	return ids
}

func sameSet(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	m := map[string]bool{}
	for _, g := range got {
		m[g] = true
	}
	for _, w := range want {
		if !m[w] {
			return false
		}
	}
	return true
}

// TestJourneyHostSupersede pins the store half of the host-redeploy rule
// (a redeployed host supersedes the silent one with the same hostname, and
// keeps its lineage) on both dialects.
func TestJourneyHostSupersede(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		org, pid := seed.OrgID, seed.ProjectID
		ctx := a.OrgCtx(org)
		t0 := a.Clock.Now()

		t.Run("redeploy replaces the silent host", func(t *testing.T) {
			hostSeen(t, a, ctx, org, pid, "old-1", "web", t0)
			hostSeen(t, a, ctx, org, pid, "old-1", "web", t0.Add(time.Hour))
			hostSeen(t, a, ctx, org, pid, "new-1", "web", t0.Add(time.Hour+8*time.Minute))
			now := t0.Add(time.Hour + 9*time.Minute)

			if n := supersede(t, a, ctx, org, now); n != 1 {
				t.Fatalf("superseded %d hosts, want 1", n)
			}
			if ids := headIDs(t, a, ctx, org, pid); !sameSet(ids, "new-1") {
				t.Fatalf("heads = %v, want only new-1", ids)
			}
			old, err := a.C.Meta.GetHost(ctx, org, pid, "old-1")
			if err != nil {
				t.Fatalf("GetHost old: %v", err)
			}
			if old.ReplacedBy != "new-1" || !old.ReplacedAt.Equal(t0.Add(time.Hour+8*time.Minute)) {
				t.Fatalf("old host replaced_by=%q replaced_at=%v", old.ReplacedBy, old.ReplacedAt)
			}
			lin, err := a.C.Meta.HostLineage(ctx, org, pid, "new-1")
			if err != nil {
				t.Fatalf("HostLineage: %v", err)
			}
			if len(lin) != 2 || lin[0].AgentID != "old-1" || lin[1].AgentID != "new-1" {
				t.Fatalf("lineage = %+v, want old-1 then new-1", lin)
			}
			if !lin[0].ReplacedAt.Equal(lin[1].FirstSeen) {
				t.Errorf("predecessor ReplacedAt %v != successor FirstSeen %v", lin[0].ReplacedAt, lin[1].FirstSeen)
			}
			// Idempotent.
			if n := supersede(t, a, ctx, org, now); n != 0 {
				t.Fatalf("second pass superseded %d, want 0", n)
			}
		})

		t.Run("blue/green: new host up before the old one dies", func(t *testing.T) {
			hostSeen(t, a, ctx, org, pid, "bg-old", "api", t0)
			hostSeen(t, a, ctx, org, pid, "bg-new", "api", t0.Add(50*time.Minute))
			hostSeen(t, a, ctx, org, pid, "bg-old", "api", t0.Add(time.Hour))
			hostSeen(t, a, ctx, org, pid, "bg-new", "api", t0.Add(time.Hour))
			// Both live: nothing replaced.
			if n := supersede(t, a, ctx, org, t0.Add(time.Hour+2*time.Minute)); n != 0 {
				t.Fatalf("superseded %d while both live, want 0", n)
			}
			hostSeen(t, a, ctx, org, pid, "bg-new", "api", t0.Add(time.Hour+6*time.Minute))
			if n := supersede(t, a, ctx, org, t0.Add(time.Hour+6*time.Minute)); n != 1 {
				t.Fatalf("superseded %d after old went silent, want 1", n)
			}
			h, _ := a.C.Meta.GetHost(ctx, org, pid, "bg-old")
			if h == nil || h.ReplacedBy != "bg-new" {
				t.Fatalf("bg-old = %+v, want replaced by bg-new", h)
			}
		})

		t.Run("resurrection makes the old host a head again", func(t *testing.T) {
			hostSeen(t, a, ctx, org, pid, "old-1", "web", t0.Add(2*time.Hour))
			h, _ := a.C.Meta.GetHost(ctx, org, pid, "old-1")
			if h == nil || h.ReplacedBy != "" || !h.ReplacedAt.IsZero() {
				t.Fatalf("resurrected host = %+v, want a head", h)
			}
			hostSeen(t, a, ctx, org, pid, "new-1", "web", t0.Add(2*time.Hour))
			// Two live hosts with one name: a real collision, both show.
			ids := headIDs(t, a, ctx, org, pid)
			if !contains(ids, "old-1") || !contains(ids, "new-1") {
				t.Fatalf("heads = %v, want both old-1 and new-1", ids)
			}
			if n := supersede(t, a, ctx, org, t0.Add(2*time.Hour+time.Minute)); n != 0 {
				t.Fatalf("superseded %d with two live same-name hosts, want 0", n)
			}
		})

		t.Run("empty hostname never supersedes", func(t *testing.T) {
			hostSeen(t, a, ctx, org, pid, "anon-old", "", t0)
			hostSeen(t, a, ctx, org, pid, "anon-new", "", t0.Add(3*time.Hour))
			supersede(t, a, ctx, org, t0.Add(3*time.Hour+time.Minute))
			h, _ := a.C.Meta.GetHost(ctx, org, pid, "anon-old")
			if h == nil || h.ReplacedBy != "" {
				t.Fatalf("anon-old = %+v, want untouched", h)
			}
		})

		t.Run("another project's host of the same name is not a successor", func(t *testing.T) {
			if err := a.C.Meta.CreateProject(ctx, &domain.Project{
				ID: "p_other", OrgID: org, Slug: "other", Name: "Other", CreatedAt: t0,
			}); err != nil {
				t.Fatalf("CreateProject: %v", err)
			}
			hostSeen(t, a, ctx, org, pid, "xp-old", "db", t0)
			hostSeen(t, a, ctx, org, "p_other", "xp-new", "db", t0.Add(4*time.Hour))
			supersede(t, a, ctx, org, t0.Add(4*time.Hour+time.Minute))
			h, _ := a.C.Meta.GetHost(ctx, org, pid, "xp-old")
			if h == nil || h.ReplacedBy != "" {
				t.Fatalf("xp-old = %+v, want untouched", h)
			}
		})

		t.Run("links follow the successor; forget removes the lineage", func(t *testing.T) {
			if err := a.C.Meta.CreateProject(ctx, &domain.Project{
				ID: "p_viewer", OrgID: org, Slug: "viewer", Name: "Viewer", CreatedAt: t0,
			}); err != nil {
				t.Fatalf("CreateProject: %v", err)
			}
			hostSeen(t, a, ctx, org, pid, "lk-old", "cache", t0)
			if err := a.C.Meta.LinkHostToProject(ctx, org, "lk-old", "p_viewer"); err != nil {
				t.Fatalf("LinkHostToProject: %v", err)
			}
			hostSeen(t, a, ctx, org, pid, "lk-new", "cache", t0.Add(5*time.Hour))
			if n := supersede(t, a, ctx, org, t0.Add(5*time.Hour+time.Minute)); n < 1 {
				t.Fatalf("superseded %d, want lk-old replaced", n)
			}
			if ids := headIDs(t, a, ctx, org, "p_viewer"); !sameSet(ids, "lk-new") {
				t.Fatalf("linked project heads = %v, want only lk-new", ids)
			}

			// Offline listing leaves replaced hosts out.
			off, err := a.C.Meta.ListOfflineHosts(ctx, org, t0.Add(5*time.Hour+time.Minute))
			if err != nil {
				t.Fatalf("ListOfflineHosts: %v", err)
			}
			for _, h := range off {
				if h.AgentID == "lk-old" {
					t.Fatal("ListOfflineHosts returned a replaced host")
				}
			}

			if err := a.C.Meta.ForgetHost(ctx, org, pid, "lk-new"); err != nil {
				t.Fatalf("ForgetHost: %v", err)
			}
			for _, id := range []string{"lk-new", "lk-old"} {
				if _, err := a.C.Meta.GetHost(ctx, org, pid, id); !errors.Is(err, domain.ErrNotFound) {
					t.Errorf("GetHost %s after forget: err=%v, want ErrNotFound", id, err)
				}
				if links, _ := a.C.Meta.ListProjectLinksForHost(ctx, org, id); len(links) != 0 {
					t.Errorf("links for %s after forget: %v", id, links)
				}
			}
			if err := a.C.Meta.ForgetHost(ctx, org, pid, "lk-new"); !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("second ForgetHost: err=%v, want ErrNotFound", err)
			}
		})

		t.Run("lineage is capped at the 50 newest instances", func(t *testing.T) {
			base := t0.Add(24 * time.Hour)
			const n = 60
			for i := 0; i < n; i++ {
				at := base.Add(time.Duration(i) * 10 * time.Minute)
				hostSeen(t, a, ctx, org, pid, fmt.Sprintf("cap-%02d", i), "cap", at)
				supersede(t, a, ctx, org, at)
			}
			lin, err := a.C.Meta.HostLineage(ctx, org, pid, "cap-59")
			if err != nil {
				t.Fatalf("HostLineage: %v", err)
			}
			if len(lin) != 50 {
				t.Fatalf("lineage length %d, want 50", len(lin))
			}
			if lin[0].AgentID != "cap-10" || lin[49].AgentID != "cap-59" {
				t.Fatalf("lineage spans %s..%s, want cap-10..cap-59", lin[0].AgentID, lin[49].AgentID)
			}
		})

		t.Run("samples stitch across the lineage", func(t *testing.T) {
			at := t0.Add(48 * time.Hour)
			hostSeen(t, a, ctx, org, pid, "st-old", "stitch", at)
			hostSeen(t, a, ctx, org, pid, "st-new", "stitch", at.Add(20*time.Minute))
			supersede(t, a, ctx, org, at.Add(20*time.Minute))
			if err := a.C.Events.IngestMetrics(ctx, []domain.SystemMetric{
				{OrgID: org, ProjectID: pid, AgentID: "st-old", Timestamp: at, CPUPct: 10},
				{OrgID: org, ProjectID: pid, AgentID: "st-new", Timestamp: at.Add(20 * time.Minute), CPUPct: 20},
				{OrgID: org, ProjectID: pid, AgentID: "someone-else", Timestamp: at.Add(time.Minute), CPUPct: 99},
			}); err != nil {
				t.Fatalf("IngestMetrics: %v", err)
			}
			got, err := a.C.Events.QueryHostSamples(ctx, org, pid, []string{"st-old", "st-new"}, at.Add(-time.Minute), at.Add(time.Hour))
			if err != nil {
				t.Fatalf("QueryHostSamples: %v", err)
			}
			if len(got) != 2 || got[0].AgentID != "st-old" || got[1].AgentID != "st-new" {
				t.Fatalf("samples = %+v, want st-old then st-new", got)
			}
		})
	})
}

func openHostAlerts(t *testing.T, a *apptest.App, ctx context.Context, org domain.OrgID) []string {
	t.Helper()
	alerts, err := a.C.Meta.ListOpenAlerts(ctx, org)
	if err != nil {
		t.Fatalf("ListOpenAlerts: %v", err)
	}
	var keys []string
	for _, al := range alerts {
		if al.TriggerKind == "host_offline" {
			keys = append(keys, al.DedupKey)
		}
	}
	return keys
}

// TestJourneyHostOfflineAlert drives the real evaluator: a silent host pages
// after 15 minutes, a normal redeploy never does, a slow one resolves itself,
// and a host that reports again clears its alert.
func TestJourneyHostOfflineAlert(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		org, pid := seed.OrgID, seed.ProjectID
		ctx := a.OrgCtx(org)

		// Normal redeploy: the old host goes silent, the new one reports 8
		// minutes later. No alert at any tick.
		hostSeen(t, a, ctx, org, pid, "fast-old", "fast", a.Clock.Now())
		for i := 0; i < 20; i++ {
			now := a.Clock.Advance(time.Minute)
			if i >= 8 {
				hostSeen(t, a, ctx, org, pid, "fast-new", "fast", now)
			}
			a.TickEvaluator()
			if keys := openHostAlerts(t, a, ctx, org); len(keys) != 0 {
				t.Fatalf("minute %d of a normal redeploy: open alerts %v", i+1, keys)
			}
		}

		// Truly dead host: nothing at 14 minutes, one alert past 15.
		hostSeen(t, a, ctx, org, pid, "slow-old", "slow", a.Clock.Now())
		hostSeen(t, a, ctx, org, pid, "back", "back", a.Clock.Now())
		keepFast := func() { hostSeen(t, a, ctx, org, pid, "fast-new", "fast", a.Clock.Now()) }
		a.Clock.Advance(14 * time.Minute)
		keepFast()
		a.TickEvaluator()
		if keys := openHostAlerts(t, a, ctx, org); len(keys) != 0 {
			t.Fatalf("at 14 minutes: open alerts %v", keys)
		}
		a.Clock.Advance(2 * time.Minute)
		keepFast()
		a.TickEvaluator()
		if keys := openHostAlerts(t, a, ctx, org); !sameSet(keys, "host_offline:slow", "host_offline:back") {
			t.Fatalf("at 16 minutes: open alerts %v, want slow and back", keys)
		}

		// A slow replacement resolves the alert; a returning host clears its own.
		hostSeen(t, a, ctx, org, pid, "slow-new", "slow", a.Clock.Now())
		hostSeen(t, a, ctx, org, pid, "back", "back", a.Clock.Now())
		a.TickEvaluator()
		if keys := openHostAlerts(t, a, ctx, org); len(keys) != 0 {
			t.Fatalf("after replacement and return: open alerts %v", keys)
		}
		if h, _ := a.C.Meta.GetHost(ctx, org, pid, "slow-old"); h == nil || h.ReplacedBy != "slow-new" {
			t.Fatalf("slow-old = %+v, want replaced by slow-new", h)
		}
	})
}

// TestJourneyHostsPageAndForget: the Hosts page shows one row per redeployed
// host, the detail modal of the head charts the lineage, and Forget is a
// responder action.
func TestJourneyHostsPageAndForget(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		org, pid := seed.OrgID, seed.ProjectID
		ctx := a.OrgCtx(org)
		// The page reads the wall clock, so the hosts are stamped with it.
		now := time.Now().UTC()
		hostSeen(t, a, ctx, org, pid, "page-old-0000", "page-box", now.Add(-2*time.Hour))
		hostSeen(t, a, ctx, org, pid, "page-new-1111", "page-box", now.Add(-time.Minute))
		supersede(t, a, ctx, org, now)

		admin := a.Admin()
		admin.Get("/hosts?project=" + string(pid)).MustOK().
			Contains("page-new-1111").NotContains("page-old-0000")
		admin.Get("/hosts/page-new-1111/details?range=14d&project="+string(pid)).MustOK().
			Contains("14d", "Forget")
		admin.Get("/hosts/page-old-0000/details?project="+string(pid)).MustOK().
			Contains("Replaced by", "page-box · page")

		a.CreateUser("viewer-h@example.com", "pw-viewer-123", "viewer")
		a.CreateUser("resp-h@example.com", "pw-resp-12345", "responder")
		viewer := a.Login("viewer-h@example.com", "pw-viewer-123")
		resp := a.Login("resp-h@example.com", "pw-resp-12345")

		viewer.PostForm("/hosts/page-new-1111/forget", nil).MustStatus(403)
		resp.PostForm("/hosts/page-new-1111/forget", nil).MustStatus(303)
		for _, id := range []string{"page-new-1111", "page-old-0000"} {
			if _, err := a.C.Meta.GetHost(ctx, org, pid, id); !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("%s after forget: err=%v, want ErrNotFound", id, err)
			}
		}
		resp.PostForm("/hosts/page-new-1111/forget", nil).MustStatus(404)
	})
}
