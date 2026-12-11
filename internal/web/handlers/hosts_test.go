// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// fakeHostsMeta embeds the interface so only what Details touches needs a
// body; anything else panics, which is the point.
type fakeHostsMeta struct {
	HostsMetaStore
	hosts   map[string]*domain.Host
	lineage []domain.HostInstance
}

func (f *fakeHostsMeta) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return []domain.Project{{ID: "p1", OrgID: "o1", Slug: "one"}}, nil
}
func (f *fakeHostsMeta) GetHost(_ context.Context, _ domain.OrgID, _ domain.ProjectID, id string) (*domain.Host, error) {
	if h, ok := f.hosts[id]; ok {
		return h, nil
	}
	return nil, domain.ErrNotFound
}
func (f *fakeHostsMeta) HostLineage(context.Context, domain.OrgID, domain.ProjectID, string) ([]domain.HostInstance, error) {
	return f.lineage, nil
}
func (f *fakeHostsMeta) ListProjectLinksForHost(context.Context, domain.OrgID, string) ([]domain.ProjectID, error) {
	return nil, nil
}

type fakeHostsEvents struct {
	HostsEventStore
	samples  []domain.SystemMetric
	gotIDs   []string
	gotSince time.Time
}

func (f *fakeHostsEvents) QueryHostSamples(_ context.Context, _ domain.OrgID, _ domain.ProjectID, ids []string, since, _ time.Time) ([]domain.SystemMetric, error) {
	f.gotIDs, f.gotSince = ids, since
	return f.samples, nil
}

const hostModalStub = `{{define "_host_modal"}}RANGE={{.Range}} BASELINING={{.Delta.Baselining}} MARKERS={{len .Markers}} REDEPLOY={{.Redeploy.Show}} FORGET={{.CanForget}} REPLACED={{.SuccessorLabel}}{{range .Charts}}{{.SVG}}{{end}}{{end}}`

func detailsFixture(now time.Time) (*HostsHandler, *fakeHostsMeta, *fakeHostsEvents) {
	redeploy := now.Add(-2 * time.Hour)
	meta := &fakeHostsMeta{
		hosts: map[string]*domain.Host{
			"new-agent": {OrgID: "o1", ProjectID: "p1", AgentID: "new-agent", Hostname: "web", FirstSeen: redeploy, LastSeen: now},
			"old-agent": {OrgID: "o1", ProjectID: "p1", AgentID: "old-agent", Hostname: "web", FirstSeen: now.Add(-10 * 24 * time.Hour), LastSeen: redeploy.Add(-9 * time.Minute), ReplacedBy: "new-agent", ReplacedAt: redeploy},
		},
		lineage: []domain.HostInstance{
			{AgentID: "old-agent", FirstSeen: now.Add(-10 * 24 * time.Hour), LastSeen: redeploy.Add(-9 * time.Minute), ReplacedAt: redeploy},
			{AgentID: "new-agent", FirstSeen: redeploy, LastSeen: now},
		},
	}
	var samples []domain.SystemMetric
	for ts := now.Add(-30 * time.Hour); ts.Before(now); ts = ts.Add(10 * time.Minute) {
		id, cpu := "new-agent", 20.0
		if ts.Before(redeploy) {
			id, cpu = "old-agent", 10.0
		}
		samples = append(samples, domain.SystemMetric{AgentID: id, Timestamp: ts, CPUPct: cpu, MemPct: 50})
	}
	events := &fakeHostsEvents{samples: samples}
	h := NewHostsHandler(meta, events, map[string]*template.Template{
		"hosts_list": template.Must(template.New("hosts_list").Parse(hostModalStub)),
	})
	h.now = func() time.Time { return now }
	return h, meta, events
}

func hostDetails(t *testing.T, h *HostsHandler, agentID, rangeKey, role string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/hosts/"+agentID+"/details?range="+rangeKey, nil)
	req.SetPathValue("agent_id", agentID)
	ctx := auth.WithActiveOrgForTest(req.Context(), "o1")
	ctx = auth.WithMembershipsForTest(ctx, []domain.Membership{{OrgID: "o1", UserID: "u1", Role: role}})
	rec := httptest.NewRecorder()
	h.Details(rec, req.WithContext(ctx))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func TestHostDetails_StitchesLineage(t *testing.T) {
	now := time.Date(2026, 9, 17, 16, 0, 0, 0, time.UTC)
	h, _, events := detailsFixture(now)

	body := hostDetails(t, h, "new-agent", "7d", domain.RoleResponder)
	if strings.Join(events.gotIDs, ",") != "old-agent,new-agent" {
		t.Fatalf("queried agent ids %v, want the whole lineage", events.gotIDs)
	}
	// The head is 2h old, but the lineage's oldest first_seen is 10 days back:
	// a redeploy must not restart baselining.
	if !strings.Contains(body, "BASELINING=false") {
		t.Errorf("baselining anchored on the head, not the lineage: %s", body[:80])
	}
	for _, want := range []string{"RANGE=7d", "MARKERS=1", "REDEPLOY=true", "FORGET=true", `class="kops-marker"`} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

func TestHostDetails_14dRange(t *testing.T) {
	now := time.Date(2026, 9, 17, 16, 0, 0, 0, time.UTC)
	h, _, events := detailsFixture(now)
	body := hostDetails(t, h, "new-agent", "14d", domain.RoleViewer)
	if !strings.Contains(body, "RANGE=14d") || !strings.Contains(body, "FORGET=false") {
		t.Fatalf("body = %.120s", body)
	}
	if !events.gotSince.Equal(now.Add(-14 * 24 * time.Hour)) {
		t.Errorf("since = %v, want 14 days back", events.gotSince)
	}
	key, since, bucket := hostRange("14d", now)
	if key != "14d" || bucket != 3600 || int(now.Sub(since).Seconds())/int(bucket) != 336 {
		t.Errorf("hostRange(14d) = %s, %v, %d", key, since, bucket)
	}
	if key, _, _ := hostRange("bogus", now); key != "24h" {
		t.Errorf("unknown range falls back to %q, want 24h", key)
	}
}

func TestHostDetails_ReplacedHostShowsSuccessor(t *testing.T) {
	now := time.Date(2026, 9, 17, 16, 0, 0, 0, time.UTC)
	h, meta, _ := detailsFixture(now)
	meta.lineage = meta.lineage[:1]
	body := hostDetails(t, h, "old-agent", "24h", domain.RoleResponder)
	if !strings.Contains(body, "REPLACED=web · new") {
		t.Fatalf("replaced host banner label missing: %.160s", body)
	}
}

func TestRedeployMarkers_Positions(t *testing.T) {
	now := time.Date(2026, 9, 17, 16, 0, 0, 0, time.UTC)
	since := now.Add(-24 * time.Hour)
	lineage := []domain.HostInstance{
		{AgentID: "a0", ReplacedAt: since.Add(-time.Hour)}, // before the window
		{AgentID: "a1", ReplacedAt: since.Add(6 * time.Hour)},
		{AgentID: "a2", ReplacedAt: since.Add(18 * time.Hour)},
		{AgentID: "a3"}, // head
	}
	ms := redeployMarkers(lineage, since, now)
	if len(ms) != 2 || ms[0].Frac != 0.25 || ms[1].Frac != 0.75 {
		t.Fatalf("markers = %+v, want 0.25 and 0.75", ms)
	}
	if ms[0].Label != "redeployed · 2026-09-16 22:00" {
		t.Errorf("label = %q", ms[0].Label)
	}
	if got := latestRedeploy(lineage, since, now); !got.Equal(since.Add(18 * time.Hour)) {
		t.Errorf("latestRedeploy = %v", got)
	}
}

func TestCompareRedeploy(t *testing.T) {
	at := time.Date(2026, 9, 17, 15, 24, 0, 0, time.UTC)
	var samples []domain.SystemMetric
	for ts := at.Add(-24 * time.Hour); ts.Before(at.Add(3 * time.Hour)); ts = ts.Add(time.Minute) {
		m := domain.SystemMetric{Timestamp: ts, CPUPct: 9, MemPct: 56, SwapPct: 12.9, DiskPct: 51}
		if !ts.Before(at) {
			m = domain.SystemMetric{Timestamp: ts, CPUPct: 9.2, MemPct: 52, SwapPct: 6.4, DiskPct: 47}
		}
		samples = append(samples, m)
	}

	if c := compareRedeploy(samples, at, at.Add(59*time.Minute)); c.Show {
		t.Fatalf("shown with under an hour since the redeploy: %+v", c)
	}
	if c := compareRedeploy(samples, time.Time{}, at.Add(2*time.Hour)); c.Show {
		t.Fatalf("shown with no redeploy: %+v", c)
	}

	c := compareRedeploy(samples, at, at.Add(2*time.Hour))
	if !c.Show || len(c.Metrics) != 4 {
		t.Fatalf("compare = %+v", c)
	}
	cpu, swap := c.Metrics[0], c.Metrics[2]
	if cpu.Label != "CPU" || !near(cpu.Before, 9) || !near(cpu.After, 9.2) || cpu.State != domain.DeltaStable {
		t.Errorf("cpu = %+v", cpu)
	}
	if swap.Label != "Swap" || !near(swap.Before, 12.9) || !near(swap.After, 6.4) || swap.State != domain.DeltaDown {
		t.Errorf("swap = %+v", swap)
	}
}

func near(a, b float64) bool { return a-b < 1e-9 && b-a < 1e-9 }
