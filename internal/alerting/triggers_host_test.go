// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// stubHosts models the two store calls HostOffline makes. supersede, when
// set, is applied to the host list on SupersedeSilentHosts — the store's
// rule itself is pinned by the dual-dialect journey in internal/e2e.
type stubHosts struct {
	hosts      []domain.Host
	supersede  func(hosts []domain.Host, now time.Time)
	supersedes int
}

func (s *stubHosts) SupersedeSilentHosts(_ context.Context, _ domain.OrgID, now time.Time) (int, error) {
	s.supersedes++
	if s.supersede != nil {
		s.supersede(s.hosts, now)
	}
	return 0, nil
}

func (s *stubHosts) ListOfflineHosts(_ context.Context, _ domain.OrgID, cutoff time.Time) ([]domain.Host, error) {
	var out []domain.Host
	for _, h := range s.hosts {
		if h.ReplacedBy == "" && h.LastSeen.Before(cutoff) {
			out = append(out, h)
		}
	}
	return out, nil
}

func TestHostOffline(t *testing.T) {
	now := time.Date(2026, 9, 17, 15, 33, 0, 0, time.UTC)
	cases := []struct {
		name      string
		hosts     []domain.Host
		supersede func([]domain.Host, time.Time)
		wantKeys  []string
	}{
		{
			name:  "live host does not fire",
			hosts: []domain.Host{{AgentID: "a1", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(-time.Minute)}},
		},
		{
			name:  "silent 14 minutes does not fire",
			hosts: []domain.Host{{AgentID: "a1", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(-14 * time.Minute)}},
		},
		{
			name:     "silent past 15 minutes fires, keyed on hostname",
			hosts:    []domain.Host{{AgentID: "a1", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(-17 * time.Minute)}},
			wantKeys: []string{"host_offline:web"},
		},
		{
			name:     "no hostname falls back to the agent id",
			hosts:    []domain.Host{{AgentID: "a1", ProjectID: "p1", LastSeen: now.Add(-time.Hour)}},
			wantKeys: []string{"host_offline:a1"},
		},
		{
			name: "already superseded does not fire",
			hosts: []domain.Host{
				{AgentID: "a1", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(-time.Hour), ReplacedBy: "a2"},
				{AgentID: "a2", Hostname: "web", ProjectID: "p1", LastSeen: now},
			},
		},
		{
			name: "superseded in the same tick does not fire",
			hosts: []domain.Host{
				{AgentID: "a1", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(-time.Hour)},
				{AgentID: "a2", Hostname: "web", ProjectID: "p1", LastSeen: now},
			},
			supersede: func(hs []domain.Host, _ time.Time) { hs[0].ReplacedBy = "a2" },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := &stubHosts{hosts: c.hosts, supersede: c.supersede}
			res := HostOffline(context.Background(), &TriggerDeps{Hosts: st}, "o1", now)
			if st.supersedes != 1 {
				t.Errorf("SupersedeSilentHosts called %d times, want once per tick", st.supersedes)
			}
			var keys []string
			for _, f := range res {
				keys = append(keys, f.DedupKey)
				if f.TriggerKind != "host_offline" || f.Severity != domain.SeverityCritical || f.ProjectID != "p1" {
					t.Errorf("firing = %+v", f)
				}
			}
			if strings.Join(keys, ",") != strings.Join(c.wantKeys, ",") {
				t.Fatalf("keys = %v, want %v", keys, c.wantKeys)
			}
		})
	}

	if res := HostOffline(context.Background(), &TriggerDeps{}, "o1", now); res != nil {
		t.Fatalf("nil dep must be a no-op: %+v", res)
	}
}

func TestHostOfflineWording(t *testing.T) {
	now := time.Date(2026, 9, 17, 15, 33, 0, 0, time.UTC)
	st := &stubHosts{hosts: []domain.Host{{AgentID: "a1", Hostname: "web-1", ProjectID: "p1", LastSeen: now.Add(-17 * time.Minute)}}}
	res := HostOffline(context.Background(), &TriggerDeps{Hosts: st}, "o1", now)
	if len(res) != 1 {
		t.Fatalf("want one firing, got %+v", res)
	}
	if res[0].Title != "Host web-1 offline" {
		t.Errorf("title = %q", res[0].Title)
	}
	if !strings.Contains(res[0].Summary, "15:16") || !strings.Contains(res[0].Summary, "17m ago") {
		t.Errorf("summary = %q, want last-seen time and age", res[0].Summary)
	}
}

// A replacement that arrives after the threshold resolves the same alert,
// and if it goes silent in turn it fires under the same key: one incident per
// machine name, not one per agent install.
func TestHostOfflineDedupAcrossLateReplacement(t *testing.T) {
	now := time.Date(2026, 9, 17, 15, 33, 0, 0, time.UTC)
	st := &stubHosts{hosts: []domain.Host{{AgentID: "a1", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(-20 * time.Minute)}}}
	d := &TriggerDeps{Hosts: st}
	first := HostOffline(context.Background(), d, "o1", now)

	st.hosts[0].ReplacedBy = "a2"
	st.hosts = append(st.hosts, domain.Host{AgentID: "a2", Hostname: "web", ProjectID: "p1", LastSeen: now.Add(time.Minute)})
	if res := HostOffline(context.Background(), d, "o1", now.Add(time.Minute)); len(res) != 0 {
		t.Fatalf("replacement reporting: want cleared, got %+v", res)
	}

	later := now.Add(time.Hour)
	again := HostOffline(context.Background(), d, "o1", later)
	if len(first) != 1 || len(again) != 1 || first[0].DedupKey != again[0].DedupKey {
		t.Fatalf("dedup keys differ across the replacement: %+v vs %+v", first, again)
	}
}
