// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package digest builds the per-project weekly digest — the "what got worse
// this week" report that's shippable both as a standalone HTML page and as a
// Monday-morning email.
//
// Design rules (KISS):
//
//   - Pure function over the existing store interfaces. No new tables, no
//     background daemons, no per-project state. Each call is a fresh read.
//   - Sane defaults, no UI knobs. Volume floors and delta thresholds are
//     compile-time constants tuned for "agency with ~10 projects."
//   - Empty states are first-class. A digest where nothing's wrong is the
//     happiest outcome and should look that way ("✅ no regressions").
//   - Only signals that actually correlate to "go look at this": slower
//     endpoints, error-up endpoints, NEW/RESURFACED error groups, degraded
//     crons, and releases shipped. Host CPU trends are intentionally omitted
//     — week-over-week host vitals are dominated by workload, not regressions.
package digest

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Window is the comparison frame for a digest run. Start..End is the "current
// week" we report on; PrevStart..PrevEnd is the matching window from the
// previous week, used by every delta-flavored signal.
type Window struct {
	Start     time.Time
	End       time.Time
	PrevStart time.Time
	PrevEnd   time.Time
}

// Digest is the rendered view-model. The template iterates these fields in
// order. Slices may be nil (no signal); the template handles that — never
// pre-allocate empty slices here just to silence a range loop.
type Digest struct {
	Project          *domain.Project
	GeneratedAt      time.Time
	Window           Window
	EndpointsSlower  []EndpointDelta
	EndpointsErrorUp []EndpointDelta
	NewGroups        []ErrorGroupSummary
	ResurfacedGroups []ErrorGroupSummary
	CronsDegraded    []MonitorSummary
	HostsSummary     string                  // one-line "all hosts stable" or "host-1 disk 67%→78%"
	Releases         []domain.ProjectRelease // releases observed this week
	// HasAnySignal is true when the digest will render at least one
	// non-empty card. Templates use this for the "✅ nothing to report"
	// hero state vs. the full layout.
	HasAnySignal bool
}

// EndpointDelta is one row in the slower/error-up sections.
type EndpointDelta struct {
	Name      string
	Method    string
	Hits      int64
	AvgMs     float64
	PrevAvgMs float64
	DeltaPct  float64 // signed; positive = slower
	ErrorRate float64 // 0..1
}

// ErrorGroupSummary is one row in the NEW/RESURFACED sections.
type ErrorGroupSummary struct {
	GroupKey   string
	Title      string
	EventCount int64
	FirstSeen  time.Time
	LastSeen   time.Time
	Regression domain.GroupRegression
}

// MonitorSummary describes one cron monitor flagged for the digest.
type MonitorSummary struct {
	ID            domain.PingMonitorID
	Name          string
	ExpectedEvery time.Duration
	LastPingAt    *time.Time // nil = never
	LateBy        time.Duration
}

// Tuning constants. Centralised here so future "make them configurable"
// requests can be rejected with one pointer.
const (
	// SlowerDeltaThreshold is the minimum % slowdown for an endpoint to land
	// in the digest's "slower" section. We pick 20% rather than the table's
	// 10% because the digest curates — a 12% bump is below the noise floor
	// of weekly variance for most agency workloads.
	SlowerDeltaThreshold = 20.0
	// ErrorRateThreshold flags an endpoint as "error-y this week" when ≥5%
	// of last-24h requests errored. Below that, intermittent errors usually
	// resolve themselves and don't deserve a Monday-morning callout.
	ErrorRateThreshold = 0.05
	// VolumeFloor is the minimum 24h hit count for an endpoint to be eligible
	// for the slower/error-up sections. Kills "Δ +400% on /admin with 3 hits"
	// noise — the single most common false-positive class in tools we benchmark.
	VolumeFloor = 50
	// QuietWindow matches the errors page; RESURFACED requires this much
	// silence before re-firing. Keep in lockstep with handlers.regressionQuietWindow.
	QuietWindow = 48 * time.Hour
	// TopEndpoints caps each endpoint section. 3 is enough for a digest —
	// agencies want "what to investigate," not a leaderboard.
	TopEndpoints = 3
	// TopNewGroups / TopResurfacedGroups cap the error-group sections.
	TopNewGroups        = 5
	TopResurfacedGroups = 3
	// MaxReleases caps the release strip. Most agencies ship < 10/week per
	// project; 10 is "enough to render without scrolling" without truncating
	// active shops.
	MaxReleases = 10
)

// Stores is the storage surface Generate needs. Defining it locally (rather
// than importing domain.MetaStore + domain.EventStore in full) keeps test
// fakes small — see internal/digest/digest_test.go for the minimal stubs.
type Stores struct {
	Meta   MetaSurface
	Errors domain.ErrorStore
	Txs    domain.TransactionStore
	Events EventSurface
}

// MetaSurface is the metadata subset the digest needs: project, monitors,
// hosts, snooze state.
type MetaSurface interface {
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	ListPingMonitorsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.PingMonitor, error)
	ListHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.Host, error)
	ListProjectHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (domain.ProjectHostView, error)
}

// EventSurface is the event subset the digest needs.
type EventSurface interface {
	LastPing(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID) (*domain.PingEvent, error)
	ListLatestVitals(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.HostVitalsLatest, error)
	ListLatestVitalsForAgents(ctx context.Context, orgID domain.OrgID, agentIDs []string) ([]domain.HostVitalsLatest, error)
}

// Generate builds the digest for one project. now is passed explicitly so
// tests can pin it; in production callers pass time.Now().UTC(). The function
// never errors fatally on a per-section failure — a digest with partial data
// is more valuable than no digest at all, so individual store errors are
// swallowed and just produce empty sections.
func Generate(ctx context.Context, s Stores, orgID domain.OrgID, projectID domain.ProjectID, now time.Time) (*Digest, error) {
	p, err := s.Meta.GetProject(ctx, orgID, projectID)
	if err != nil {
		return nil, fmt.Errorf("get project: %w", err)
	}
	window := Window{
		Start:     now.Add(-7 * 24 * time.Hour),
		End:       now,
		PrevStart: now.Add(-14 * 24 * time.Hour),
		PrevEnd:   now.Add(-7 * 24 * time.Hour),
	}
	d := &Digest{Project: p, GeneratedAt: now, Window: window}

	// Endpoints — slower + error-up, same query that drives the page.
	if s.Txs != nil {
		stats, _ := s.Txs.ListEndpointStats(ctx, domain.EndpointStatQuery{
			OrgID:       orgID,
			ProjectID:   projectID,
			WindowStart: now.Add(-24 * time.Hour),
			WindowEnd:   now,
			PrevStart:   now.Add(-8 * 24 * time.Hour),
			PrevEnd:     now.Add(-7 * 24 * time.Hour),
			Limit:       200,
		})
		d.EndpointsSlower, d.EndpointsErrorUp = classifyEndpoints(stats)
	}

	// Error groups — NEW + RESURFACED.
	if s.Errors != nil {
		groups, _ := s.Errors.ListErrorGroups(ctx, domain.ErrorGroupQuery{
			OrgID:     orgID,
			ProjectID: &projectID,
			Status:    "open",
			Limit:     500,
		})
		if len(groups) > 0 {
			keys := make([]string, 0, len(groups))
			for _, g := range groups {
				keys = append(keys, g.GroupKey)
			}
			prior, _ := s.Errors.LastEventBeforePerGroup(ctx, orgID, projectID, keys, now.Add(-QuietWindow))
			d.NewGroups, d.ResurfacedGroups = classifyGroups(groups, prior, now)
		}
		releases, _ := s.Errors.ListProjectReleases(ctx, orgID, projectID, window.Start, MaxReleases)
		d.Releases = releases
	}

	// Crons — currently late or never-pinged.
	if s.Meta != nil {
		mons, _ := s.Meta.ListPingMonitorsForProject(ctx, orgID, projectID)
		d.CronsDegraded = classifyCrons(ctx, s.Events, mons, now)
	}

	// Hosts — one-sentence summary.
	if s.Meta != nil && s.Events != nil {
		d.HostsSummary = hostsSummary(ctx, s, orgID, projectID)
	}

	d.HasAnySignal = len(d.EndpointsSlower) > 0 ||
		len(d.EndpointsErrorUp) > 0 ||
		len(d.NewGroups) > 0 ||
		len(d.ResurfacedGroups) > 0 ||
		len(d.CronsDegraded) > 0
	return d, nil
}

// classifyEndpoints splits the stats list into the slower and error-up
// sections. Both apply the volume floor; both cap at TopEndpoints.
func classifyEndpoints(stats []domain.EndpointStat) (slower, errorUp []EndpointDelta) {
	for _, s := range stats {
		if s.Hits < VolumeFloor {
			continue
		}
		// SLOWER: requires a usable baseline and a Δ above the threshold.
		if s.HasPrev && s.PrevAvgMs > 0 {
			pct := (s.AvgMs - s.PrevAvgMs) / s.PrevAvgMs * 100
			if pct >= SlowerDeltaThreshold {
				slower = append(slower, EndpointDelta{
					Name:      s.Name,
					Method:    s.Method,
					Hits:      s.Hits,
					AvgMs:     s.AvgMs,
					PrevAvgMs: s.PrevAvgMs,
					DeltaPct:  pct,
					ErrorRate: s.ErrorRate,
				})
			}
		}
		// ERROR-UP: error rate alone, no baseline needed. A 100% error rate
		// is alarming whether or not we have last-week data to compare.
		if s.ErrorRate >= ErrorRateThreshold {
			errorUp = append(errorUp, EndpointDelta{
				Name:      s.Name,
				Method:    s.Method,
				Hits:      s.Hits,
				AvgMs:     s.AvgMs,
				PrevAvgMs: s.PrevAvgMs,
				ErrorRate: s.ErrorRate,
			})
		}
	}
	// Sort by impact (Δ% for slower, error-rate × hits for error-up) then cap.
	sort.SliceStable(slower, func(i, j int) bool { return slower[i].DeltaPct > slower[j].DeltaPct })
	if len(slower) > TopEndpoints {
		slower = slower[:TopEndpoints]
	}
	sort.SliceStable(errorUp, func(i, j int) bool {
		return errorUp[i].ErrorRate*float64(errorUp[i].Hits) > errorUp[j].ErrorRate*float64(errorUp[j].Hits)
	})
	if len(errorUp) > TopEndpoints {
		errorUp = errorUp[:TopEndpoints]
	}
	return slower, errorUp
}

// classifyGroups uses domain.ClassifyRegression on each group and buckets the
// results, sorted by event_count desc within each bucket.
func classifyGroups(groups []domain.ErrorGroup, prior map[string]time.Time, now time.Time) (newer, resurfaced []ErrorGroupSummary) {
	for _, g := range groups {
		reg := domain.ClassifyRegression(g, now, QuietWindow, prior[g.GroupKey])
		summary := ErrorGroupSummary{
			GroupKey:   g.GroupKey,
			Title:      g.Title,
			EventCount: g.EventCount,
			FirstSeen:  g.FirstSeen,
			LastSeen:   g.LastSeen,
			Regression: reg,
		}
		switch reg {
		case domain.RegressionNew:
			newer = append(newer, summary)
		case domain.RegressionResurfaced:
			resurfaced = append(resurfaced, summary)
		}
	}
	sort.SliceStable(newer, func(i, j int) bool { return newer[i].EventCount > newer[j].EventCount })
	if len(newer) > TopNewGroups {
		newer = newer[:TopNewGroups]
	}
	sort.SliceStable(resurfaced, func(i, j int) bool { return resurfaced[i].EventCount > resurfaced[j].EventCount })
	if len(resurfaced) > TopResurfacedGroups {
		resurfaced = resurfaced[:TopResurfacedGroups]
	}
	return newer, resurfaced
}

// classifyCrons returns one summary per currently-late cron monitor. We don't
// distinguish "lateness that started this week" from "lateness that's been
// ongoing" in v1 — the warroom already shows it, the digest just surfaces
// the list as a Monday-morning checklist.
func classifyCrons(ctx context.Context, events EventSurface, mons []domain.PingMonitor, now time.Time) []MonitorSummary {
	if events == nil {
		return nil
	}
	var out []MonitorSummary
	for _, m := range mons {
		if m.Kind != "cron" {
			continue
		}
		last, _ := events.LastPing(ctx, m.OrgID, m.ID)
		if last == nil {
			out = append(out, MonitorSummary{
				ID: m.ID, Name: m.Name, ExpectedEvery: m.ExpectedEvery,
				LateBy: now.Sub(m.CreatedAt),
			})
			continue
		}
		age := now.Sub(last.Timestamp)
		if age > m.ExpectedEvery+m.GraceWindow {
			ts := last.Timestamp
			out = append(out, MonitorSummary{
				ID: m.ID, Name: m.Name, ExpectedEvery: m.ExpectedEvery,
				LastPingAt: &ts,
				LateBy:     age - (m.ExpectedEvery + m.GraceWindow),
			})
		}
	}
	// Sort by name for stable rendering; users scanning the list want
	// alphabetical, not "most late."
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// hostsSummary returns the one-sentence host status used in the digest. The
// truthy outcomes are "all hosts stable", "1 host degraded: <name>",
// "no hosts reporting", or "<n> hosts stable, 1 with disk > 80%". We pick the
// most-alarming signal and report it. KISS.
func hostsSummary(ctx context.Context, s Stores, orgID domain.OrgID, projectID domain.ProjectID) string {
	// Owned AND linked. Using ListHosts alone made this section report "No
	// hosts reporting." for a project whose host was linked in from another
	// project, while the hosts page and the warroom showed that same host live
	// — three views of one fact, disagreeing.
	view, _ := s.Meta.ListProjectHosts(ctx, orgID, projectID)
	hosts := view.Hosts
	if len(hosts) == 0 {
		return "No hosts reporting."
	}
	vitals, _ := s.Events.ListLatestVitals(ctx, orgID, projectID)
	// A linked host's metrics are stored under its OWNING project, so the
	// project-scoped query above cannot see them.
	if ids := linkedIDs(view); len(ids) > 0 {
		if extra, err := s.Events.ListLatestVitalsForAgents(ctx, orgID, ids); err == nil {
			vitals = append(vitals, extra...)
		}
	}
	byAgent := make(map[string]domain.HostVitalsLatest, len(vitals))
	for _, v := range vitals {
		byAgent[v.AgentID] = v
	}
	var highDisk []string
	for _, h := range hosts {
		v, ok := byAgent[h.AgentID]
		if !ok {
			continue
		}
		if v.DiskPct >= 80 {
			name := h.Hostname
			if name == "" {
				name = h.AgentID
			}
			highDisk = append(highDisk, fmt.Sprintf("%s disk at %.0f%%", name, v.DiskPct))
		}
	}
	if len(highDisk) > 0 {
		if len(highDisk) == 1 {
			return fmt.Sprintf("%d host%s reporting; ⚠ %s.",
				len(hosts), pluralS(len(hosts)), highDisk[0])
		}
		return fmt.Sprintf("%d host%s reporting; ⚠ %d with disk ≥ 80%%.",
			len(hosts), pluralS(len(hosts)), len(highDisk))
	}
	return fmt.Sprintf("%d host%s stable.", len(hosts), pluralS(len(hosts)))
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// linkedIDs lists the agent ids that reached this project by link rather than
// ownership — the ones whose vitals must be fetched by agent.
func linkedIDs(v domain.ProjectHostView) []string {
	if len(v.LinkedIDs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(v.LinkedIDs))
	for _, h := range v.Hosts {
		if v.LinkedIDs[h.AgentID] {
			ids = append(ids, h.AgentID)
		}
	}
	return ids
}
