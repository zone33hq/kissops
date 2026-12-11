// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/metrics"
	"github.com/zone33hq/kissops/internal/plan"
	"github.com/zone33hq/kissops/internal/probes"
	"github.com/zone33hq/kissops/internal/retention"
	"github.com/zone33hq/kissops/internal/selflog"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

func StartWorkers(ctx context.Context, c *Container) {
	// The instance error log (I5–I8). Installed before the other workers so
	// their first failures are kept; cleared on shutdown so a late log line
	// counts as dropped instead of queuing into a stopped writer.
	instanceLog := selflog.NewWriter(c.Meta)
	selflog.SetSink(instanceLog)
	go func() {
		instanceLog.Run(ctx)
		selflog.SetSink(nil)
	}()

	if c.SelfReport != nil {
		selflog.SetReporter(c.SelfReport)
		go func() {
			c.SelfReport.Run(ctx)
			selflog.SetReporter(nil)
		}()
	}

	// One-shot, before the periodic workers: fill the uptime rollup from raw
	// ping history for any org that has none yet (the boot after migration
	// 0051). Synchronous because it is bounded by "rollup is empty" and the
	// status page would otherwise serve a 90-day figure of zero for however
	// long it took.
	BackfillPingRollups(ctx, c.Meta, c.Events)

	// Engine upkeep, if the backend has any. Postgres provisions day
	// partitions ahead of ingest; SQLite has nothing here. Started first,
	// because the partitions have to exist before the rows that go in them.
	for _, w := range c.Stores.Maintenance {
		go w.Run(ctx)
	}

	// envHealth is the in-memory health of the environment destination,
	// shared between the prune guard (RecordLost), the archive worker
	// (Record) and the health view read by the stalled-archive trigger.
	envHealth := archive.NewEnvHealth()

	// entitled gates the archive worker, the prune guard and the health view
	// by plan, all three from this one closure: the archive package must not
	// know about tiers, so the plan gate arrives this way. Scoped to the org
	// being asked about — a read of that tenant's own row, not instance-wide
	// work. Shared rather than copy-pasted so an unentitled org cannot drift
	// into "archived by the worker but shown no floor" or "shown a floor but
	// never archived" between the three.
	//
	// The lookup error is propagated, not logged here and swallowed into
	// "false": the worker, the guard and the health view each decide what a
	// lookup error means for them (archive.Guard.Entitled and
	// archive.HealthView.Entitled doc comments), and the worker is the only
	// one of the three where logging and treating it as "not entitled" is
	// safe — the guard must fail closed (hold the logs) and the health view
	// must page "status unknown", not quietly show nothing. Logging here too
	// would also spam one line per org per tick during an outage.
	var entitled func(orgID domain.OrgID) (bool, error)
	if c.Archive != nil {
		entitled = func(orgID domain.OrgID) (bool, error) {
			org, err := c.Meta.GetOrg(tenant.With(ctx, orgID), orgID)
			if err != nil {
				return false, err
			}
			return plan.CanArchive(org), nil
		}
	}

	pruner := retention.New(c.Events, c.Meta, c.Meta, 24*time.Hour).WithSessions(c.Meta)
	if c.Archive != nil {
		pruner = pruner.WithGuard(archiveGuard{
			g: &archive.Guard{
				Source: c.Archive.Source, Manifest: c.Archive.Manifest, Projects: projectIDLister{meta: c.Meta}, Resolver: c.Archive.Resolver,
				SealLag: c.Cfg.ArchiveSealLag, GraceDays: c.Cfg.ArchiveGraceDays, Entitled: entitled,
			},
			envHealth: envHealth,
			dests:     c.Archive.Dests,
			resolver:  c.Archive.Resolver,
		})
	}
	go pruner.Run(ctx)

	// Log archive: copies sealed hours to the bucket. No-op per project
	// until a destination resolves.
	if c.Archive != nil {
		archiveWorker := archive.NewWorker(archive.WorkerDeps{
			Orgs:     c.Meta,
			Projects: projectIDLister{meta: c.Meta},
			Source:   c.Archive.Source,
			Manifest: c.Archive.Manifest,
			Dests:    c.Archive.Dests,
			Lease:    c.Archive.Lease,
			Resolver: c.Archive.Resolver,
			OpenBucket: func(d domain.ArchiveDest) (domain.ObjectStore, error) {
				return archive.NewBucketWithTransport(d, c.Cfg.OutboundPolicy().Transport())
			},
			EnvHealth: envHealth,
			Entitled:  entitled,
		}, archive.WorkerOptions{SealLag: c.Cfg.ArchiveSealLag})
		go archiveWorker.Run(ctx)
	}

	// Hourly rollup of closed transaction hours. Separate from the pruner so
	// the "Δ vs 7d" column reads fresh aggregates and the prune stays short.
	go metrics.NewRollupWorker(c.Events, time.Hour).Run(ctx)

	// Endpoint-perf aggregator: drains in-memory windows into transaction_events
	// every cfg.EndpointPerfFlushInterval. On ctx-cancel, Run does one final
	// flush before returning so we don't lose the last partial window.
	go c.TxAggregator.Run(ctx)

	// Route-timing flush: every 5 minutes. The row grain is still hourly
	// (route_timings_hourly) and the upsert is additive, so flushing more
	// often than that produces byte-identical rows — it just bounds how much
	// is lost on an unclean shutdown to a few minutes instead of up to an
	// hour (a `make ship` restart used to lose ~30min of timings on average).
	go RunRouteFlush(ctx, c.RouteTimer, c.Meta, 5*time.Minute)

	// Storage scans: first one after initialProfileScanDelay (not at boot —
	// right after a deploy is the coldest, busiest moment), then every 6h.
	// Skipped entirely when no profiler registered.
	if len(c.Profilers) > 0 {
		go RunProfileScans(ctx, c.Scanner, initialProfileScanDelay, 6*time.Hour)
	}

	// Daily SQLite snapshot. Postgres
	// is backed up by the pg_dump companion container instead.
	if c.Cfg.BackupDir != "" && c.Cfg.Backend != "postgres" {
		go RunBackups(ctx, c.Cfg)
	}

	// Uptime probes: tick every 60s minimum, 32 concurrent probes. A tick
	// waits for its slowest probe and the ticker drops a tick that is still
	// running, so the budget is workers × 60s: with 4 workers, nine targets
	// timing out at the 30s cap overran every tick and moved every monitor,
	// the healthy ones included, to every two minutes — during the very
	// outage being watched. A worker is a goroutine waiting on the network
	// and holds no database connection while it waits.
	uptime := probes.NewUptime(c.Meta, c.Bus, 60*time.Second, 32).WithPolicy(c.Cfg.OutboundPolicy())
	go uptime.Run(ctx)

	// Alerting: evaluator + escalator.
	// The archive health view is built here, where envHealth lives, and
	// published on the container so TriggerDepsFor (shared with the apptest
	// fixture) and the HTTP handlers read the same instance. Nil when the
	// backend has no archive stores; the trigger and the banner are quiet then.
	if c.Archive != nil {
		c.ArchiveHealth = &archive.HealthView{
			Dests: c.Archive.Dests, Env: c.Archive.Resolver.Env(), EnvHealth: envHealth,
			Source: c.Archive.Source, Manifest: c.Archive.Manifest, Projects: projectIDLister{meta: c.Meta}, Resolver: c.Archive.Resolver,
			SealLag: c.Cfg.ArchiveSealLag, Entitled: entitled,
		}
	}
	evaluator := alerting.NewEvaluator(c.Meta, TriggerDepsFor(c), 30*time.Second)
	go evaluator.Run(ctx)

	// The notifier registry is built once in wire.go and shared between the
	// escalator and the channels handler (Send test).
	escalator := alerting.NewEscalator(c.Meta, c.Notifiers, 10*time.Second, notificationBaseURL(c.Cfg))
	go escalator.Run(ctx)
}

// TriggerDepsFor wires the evaluator's trigger inputs from the container.
// Shared by StartWorkers and the apptest fixture so a test evaluator sees
// exactly the adapters production does. ArchiveHealth is whatever
// StartWorkers published, or nil.
func TriggerDepsFor(c *Container) *alerting.TriggerDeps {
	return &alerting.TriggerDeps{
		LatePings:       c.Events,
		ErrorCount:      errorCounterAdapter{events: c.Events, meta: c.Meta},
		LastPing:        lastPingAdapter{events: c.Events, meta: c.Meta},
		LateBackups:     c.Backups,
		ShrunkBackups:   c.Backups,
		ErrorGroupRules: c.Events,
		ArchiveHealth:   c.ArchiveHealth,
		ExposedTokens:   c.Meta,
		Hosts:           c.Meta,
		Maintenance:     &alerting.MaintenanceWatch{SaaS: c.Cfg.DeployMode == "saas"},
	}
}

// errorCounterAdapter satisfies alerting.ErrorCounter using the existing stores.
type errorCounterAdapter struct {
	events interface {
		CountErrorsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error)
		CountErrorsInWindowByPlatform(context.Context, domain.OrgID, domain.ProjectID, string, time.Time, time.Time) (int64, error)
	}
	meta interface {
		ListProjects(context.Context, domain.OrgID) ([]domain.Project, error)
	}
}

func (a errorCounterAdapter) CountErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error) {
	return a.events.CountErrorsInWindow(ctx, orgID, projectID, since, until)
}
func (a errorCounterAdapter) CountBrowserErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error) {
	return a.events.CountErrorsInWindowByPlatform(ctx, orgID, projectID, "javascript", since, until)
}
func (a errorCounterAdapter) ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error) {
	return a.meta.ListProjects(ctx, orgID)
}

// lastPingAdapter satisfies alerting.LastPingProbe.
type lastPingAdapter struct {
	events interface {
		RecentPings(context.Context, domain.OrgID, domain.PingMonitorID, int) ([]domain.PingEvent, error)
	}
	meta interface {
		ListActiveMonitors(context.Context, domain.OrgID) ([]domain.PingMonitor, error)
	}
}

func (a lastPingAdapter) RecentPings(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID, n int) ([]domain.PingEvent, error) {
	return a.events.RecentPings(ctx, orgID, id, n)
}
func (a lastPingAdapter) ListActiveMonitors(ctx context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error) {
	return a.meta.ListActiveMonitors(ctx, orgID)
}

// projectIDLister narrows ListProjects to ids for the archive worker.
type projectIDLister struct{ meta domain.MetaStore }

func (p projectIDLister) ListProjectIDs(ctx context.Context, orgID domain.OrgID) ([]domain.ProjectID, error) {
	projects, err := p.meta.ListProjects(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ProjectID, len(projects))
	for i, pr := range projects {
		out[i] = pr.ID
	}
	return out, nil
}

// archiveGuard adapts archive.Guard to retention.PruneGuard, logs the hours
// that fell past grace and are about to be pruned unarchived, and records
// that loss against the resolved destination's health so the archive_lost
// trigger can see it.
type archiveGuard struct {
	g         *archive.Guard
	envHealth *archive.EnvHealth
	dests     domain.ArchiveDestStore
	resolver  *archive.Resolver
}

func (a archiveGuard) Floors(ctx context.Context, orgID domain.OrgID, pol domain.RetentionPolicy, now time.Time) (map[string]time.Time, error) {
	floors, lost, err := a.g.Floors(ctx, orgID, pol, now)
	for _, l := range lost {
		slog.Error("retention: pruning unarchived hours, archive stalled past grace",
			"org", orgID, "project", l.ProjectID, "hours", l.Hours, "category", l.Category, "since", l.Start)
		a.recordLost(ctx, orgID, l, now)
	}
	return floors, err
}

// recordLost attributes one lost floor to the resolved destination's
// health: the env destination has no row, so it goes to envHealth; a
// stored destination's row is bumped through RecordArchiveHealth, keyed by
// "" for the org-level row or the project id for a project row.
func (a archiveGuard) recordLost(ctx context.Context, orgID domain.OrgID, l domain.ArchiveFloor, now time.Time) {
	if a.resolver == nil {
		return
	}
	dest, err := a.resolver.Resolve(ctx, orgID, l.ProjectID)
	if err != nil || dest == nil {
		return
	}
	if dest.Source == "env" {
		if a.envHealth != nil {
			a.envHealth.RecordLost(orgID, l.Hours)
		}
		return
	}
	if a.dests == nil {
		return
	}
	pid := l.ProjectID
	if dest.Source == "org" {
		pid = ""
	}
	if err := a.dests.RecordArchiveHealth(ctx, orgID, pid, now, archive.LostError(l.Hours, l.Category)); err != nil {
		slog.Error("archive: record lost health failed", "org", orgID, "project", pid, "err", err)
	}
}

// notificationBaseURL is the origin alert notifications link to: BASE_URL, the
// address a reader reaches this instance on. The listen address is only right
// on the machine itself, and a link to it is dead in every email, SMS and
// webhook that leaves it.
func notificationBaseURL(cfg Config) string {
	return strings.TrimRight(cfg.BaseURL, "/")
}
