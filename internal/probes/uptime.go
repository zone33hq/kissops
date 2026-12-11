// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package probes runs the active probe loop for every monitor whose kind
// registers itself in this package (see kind.go, kind_http.go). Cron
// monitors are the one passive kind — they are pinged in from outside via
// /ping/{token} and never reach this loop.
//
// Design:
//   - A single master ticker fires every `interval` (clamped >= 60s).
//   - On each tick we list all active monitors and fan them out into a
//     buffered channel consumed by a worker pool of `concurrency` goroutines.
//   - Each worker looks up the monitor's kind in the registry, builds that
//     kind's config map, and calls Probe with a per-probe timeout — status=ok
//     when Probe says so, status=fail otherwise — then records a PingEvent
//     via the bus.
//
// This worker is the only component that writes ping_events for active
// monitors. Cron monitors continue to come in via /ping/{token}.
package probes

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// maxAssertBytes bounds how much of a response body a content assertion reads.
const maxAssertBytes = 64 << 10

const (
	minInterval    = 60 * time.Second
	maxTimeout     = 30 * time.Second
	defaultTimeout = 10 * time.Second
)

type MonitorSource interface {
	ListPingMonitors(ctx context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error)
	ListOrgIDs(ctx context.Context) ([]domain.OrgID, error)
	UpdateMonitorTLSExpiry(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID, expiry *time.Time) error
	// ListSnoozedProjects returns the org's projects currently inside a
	// declared maintenance window — the same project snooze that already holds
	// alert notifications. Read once per org per tick, not once per probe.
	ListSnoozedProjects(ctx context.Context, orgID domain.OrgID, now time.Time) ([]domain.ProjectID, error)
}

type Uptime struct {
	monitors    MonitorSource
	bus         domain.EventBus
	interval    time.Duration
	concurrency int
	httpClient  *http.Client
	// kinds overrides the package registry when non-nil, so tests can
	// dispatch to fakes without registering them globally. Production
	// leaves this nil and goes through Lookup.
	kinds map[string]Kind
	// env is the dial/resolve/HTTP surface every Kind probes through, always
	// through an outbound policy: NewUptime seeds it with the strict default,
	// WithPolicy replaces it with the configured one.
	env Env
	// nextDue is when each monitor may be probed again, by monitor id. In
	// memory on purpose: a restart loses it, everything is due at once, and
	// that is precisely the burst every tick produces today — not worth a
	// column, a migration or a write per probe.
	//
	// Written only from Tick, which the runner calls serially, so it needs no
	// lock. The worker pool never touches it.
	nextDue map[domain.PingMonitorID]time.Time
	// now is the clock, swapped in tests so a ten-minute schedule can be
	// exercised without waiting ten minutes.
	now func() time.Time
	// proxyStats counts this prober's outbound-proxy traffic; nil without a
	// proxy. Read and reset once per pass into the heartbeat (spec D11).
	proxyStats *netguard.ProxyStats
}

func NewUptime(monitors MonitorSource, bus domain.EventBus, interval time.Duration, concurrency int) *Uptime {
	if interval < minInterval {
		interval = minInterval
	}
	if concurrency <= 0 {
		concurrency = 4
	}
	u := &Uptime{
		monitors:    monitors,
		bus:         bus,
		nextDue:     map[domain.PingMonitorID]time.Time{},
		now:         time.Now,
		interval:    interval,
		concurrency: concurrency,
		// One client for all probes; per-request timeout comes from context,
		// so the client-wide Timeout stays 0.
		httpClient: &http.Client{},
	}
	// Guarded from the start: the strictest outbound policy (no private,
	// loopback or link-local destinations) until the caller widens it with
	// WithPolicy. A prober that forgot its wiring must fail closed, not dial
	// cloud metadata. Tests probing an httptest server on loopback opt out
	// explicitly with WithPolicy(netguard.Policy{AllowPrivate: true}).
	return u.WithPolicy(netguard.Policy{})
}

// WithTransport routes every HTTP probe through rt, which in production is
// the netguard transport: a monitor pointed at cloud metadata or, on the
// SaaS, at a private address, fails with a blocked-destination error instead
// of answering questions about the operator's network.
//
// It leaves env.Dial/env.LookupHost on the policy already in place, so it
// only affects the HTTP kind. A test that hands it a plain transport opts the
// HTTP path out of the guard on purpose; production wiring uses WithPolicy.
func (u *Uptime) WithTransport(rt http.RoundTripper) *Uptime {
	u.httpClient.Transport = rt
	return u
}

// WithPolicy routes every probe — HTTP's dial, and any other kind's dial and
// DNS lookups — through p, the outbound policy: a monitor pointed at cloud
// metadata or, on the SaaS, at a private address, fails with a
// blocked-destination error instead of answering questions about the
// operator's network.
func (u *Uptime) WithPolicy(p netguard.Policy) *Uptime {
	if p.Proxy != nil {
		// The prober's own counters, so the heartbeat reports probes and
		// not webhook deliveries sharing the same configuration.
		u.proxyStats = &netguard.ProxyStats{}
		p.Stats = u.proxyStats
	}
	u.httpClient.Transport = p.Transport()
	u.env = Env{
		Dial:       p.DialContext,
		LookupHost: p.ResolveAllowed,
		HTTP:       u.httpClient,
		Timeout:    defaultTimeout,
	}
	if p.Proxy != nil {
		u.env.Proxied = p.Proxied
	}
	return u
}

// WithClock replaces the runner's clock, so a test can drive a ten-minute
// probe schedule without waiting ten minutes. Production leaves it at
// time.Now.
//
// The schedule is the only thing that reads it: a probe's own timestamp and
// timeout still come from the real clock, because a probe measures a real
// network round trip and nothing about that is simulated.
func (u *Uptime) WithClock(now func() time.Time) *Uptime {
	if now != nil {
		u.now = now
	}
	return u
}

func (u *Uptime) Run(ctx context.Context) {
	// First tick fires 30s after boot — long enough for the rest of the
	// process to settle, short enough that a freshly created uptime monitor
	// gets its first probe within a minute or so.
	first := time.NewTimer(30 * time.Second)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
		u.Tick(ctx)
	}
	t := time.NewTicker(u.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			u.Tick(ctx)
		}
	}
}

// Tick runs one probe pass. Run calls it on a timer; tests drive it directly
// so no test ever waits on the 30s first-tick timer. Exported to match
// Evaluator.Tick, Escalator.Tick and Pruner.Tick — the four workers whose
// heartbeat names the support analyzer's rules match on, and which
// selfstat's wiring test drives to prove those heartbeats are still wired.
func (u *Uptime) Tick(ctx context.Context) {
	// start, lastErr, queued, orgIDs and cancelled are declared up front,
	// before the defer that reads them. Tick has three exit paths —
	// ListOrgIDs failing, ctx being cancelled mid-queue, and the normal end
	// — and a defer cannot close over variables declared after it runs. A
	// beat written only at the bottom of this function would be skipped on
	// the first two exits, and a worker that looks dead every time it shuts
	// down is exactly the false alarm the worker_silent rule must never
	// produce.
	start := time.Now()
	var lastErr error
	var queued int
	var orgIDs []domain.OrgID
	var cancelled int64
	var unknownKind int64
	var misconfigured int64
	// unmeasured counts probes that produced no verdict about their target
	// this tick (shutdown, blocked egress, a panicking kind). It is the
	// operator-side signal for StatusUnknown: those samples are excluded from
	// every customer-facing number, so without this they would be invisible.
	var unmeasured atomic.Int64
	defer func() {
		// cancelled (ctx.Done() firing mid-queue, e.g. a `make ship` restart)
		// is recorded as a count, not as lastErr: ErrType must mean
		// "something broke," and a routine shutdown is not that. Operators
		// read this worker's last heartbeat straight out of a support bundle
		// — every graceful restart surfacing as a fault there would train
		// them to ignore real ones.
		fields := map[string]int64{
			"duration_ms": time.Since(start).Milliseconds(),
			"probed":      int64(queued),
			"orgs":        int64(len(orgIDs)),
			"period_ms":   u.interval.Milliseconds(),
		}
		if cancelled == 1 {
			fields["cancelled"] = 1
		}
		if unknownKind > 0 {
			fields["unknown_kind"] = unknownKind
		}
		if misconfigured > 0 {
			fields["misconfigured"] = misconfigured
		}
		if n := unmeasured.Load(); n > 0 {
			fields["unmeasured"] = n
		}
		if ps := u.proxyStats; ps != nil {
			// Swapped, not loaded: each beat reports its own pass. Ticks are
			// serial, so nothing else is counting into them meanwhile.
			fields["proxied"] = ps.Proxied.Swap(0)
			fields["proxy_refused"] = ps.Refused.Swap(0)
			fields["proxy_unreachable"] = ps.Unreachable.Swap(0)
		}
		selfstat.Beat("uptime", lastErr, fields)
	}()

	// Unscoped by design — instance-wide: the fan-out driver has no tenant of
	// its own; it is what decides which tenants there are to fan out to.
	var err error
	orgIDs, err = u.monitors.ListOrgIDs(tenant.AsSystem(ctx))
	if err != nil {
		slog.Error("probes: list orgs failed", "err", err)
		lastErr = err
		return
	}

	jobs := make(chan domain.PingMonitor, 64)
	done := make(chan struct{})

	for i := 0; i < u.concurrency; i++ {
		go u.worker(ctx, jobs, done, &unmeasured)
	}

	// warnedKinds dedupes the unknown-kind log line to once per kind per
	// tick: an instance with a stale row (a kind removed after an
	// extension's Go binary rolled back, say) must not spam its log once
	// per monitor per tick forever.
	warnedKinds := map[string]bool{}
	// One clock reading for the whole pass, so every monitor in a tick is
	// measured against the same instant and a slow tick cannot make a later
	// monitor's next due time drift further out than an earlier one's.
	tickAt := u.clock()
	if u.nextDue == nil {
		// Tests build an Uptime by struct literal, bypassing NewUptime. An
		// empty schedule means "everything is due", which is the correct
		// reading for a runner that has never ticked.
		u.nextDue = map[domain.PingMonitorID]time.Time{}
	}
	// seen collects the ids still configured; anything else is dropped from
	// nextDue at the end, so a deleted monitor cannot leak an entry per id
	// forever on a long-running instance.
	seen := make(map[domain.PingMonitorID]bool)
	for _, orgID := range orgIDs {
		orgCtx := tenant.With(ctx, orgID)
		// One lookup per org per tick. A probe inside a declared window is
		// still taken and still recorded truthfully; only the availability
		// fraction ignores it, and only because the window was declared
		// BEFORE the probe ran.
		snoozed := map[domain.ProjectID]bool{}
		if ids, err := u.monitors.ListSnoozedProjects(orgCtx, orgID, tickAt); err != nil {
			// Fail towards counting: an unreadable snooze list must never
			// silently excuse downtime. The samples count, as they did before
			// maintenance windows existed.
			slog.Warn("probes: snoozed projects unreadable; counting every sample", "org", orgID, "err", err)
		} else {
			for _, id := range ids {
				snoozed[id] = true
			}
		}
		mons, err := u.monitors.ListPingMonitors(orgCtx, orgID)
		if err != nil {
			slog.Error("probes: list monitors failed", "org", orgID, "err", err)
			continue
		}
		for _, m := range mons {
			if !domain.IsActiveMonitorKind(m.Kind) {
				continue
			}
			kind, ok := u.lookup(m.Kind)
			if !ok {
				unknownKind++
				if !warnedKinds[m.Kind] {
					warnedKinds[m.Kind] = true
					slog.Warn("probes: unknown monitor kind, monitor skipped", "monitor", m.ID, "kind", m.Kind)
				}
				continue
			}
			// A misconfigured row (an uptime monitor with no URL, a TCP
			// monitor with no host:port) must not page: it skips silently
			// here — logged and counted, but nothing reaches the bus — the
			// same way an empty URL used to be skipped before every kind
			// had its own Validate. Each monitor only appears once per
			// tick, so this needs no per-kind dedup the way the unknown-kind
			// log line does.
			if err := kind.Validate(ConfigFor(m)); err != nil {
				misconfigured++
				slog.Warn("probes: monitor misconfigured, skipped", "monitor", m.ID, "err", err)
				continue
			}
			seen[m.ID] = true
			// Not due yet: a monitor configured "every 5m" is probed every
			// five ticks, not five times too often as it was until now (the
			// monitors page has been printing its real interval the whole
			// time). An id with no entry is due immediately, which makes a
			// restart behave exactly like today.
			//
			// Due within half a tick counts as due. Ticks are never exactly
			// one period apart — tickAt is read after ListOrgIDs, so it
			// carries that query's wait for the connection — and a tick a
			// millisecond "early" used to skip its every-1m monitors,
			// running them every two minutes. Half a tick cannot make a
			// monitor run early by a whole tick, so the intervals hold.
			if due, ok := u.nextDue[m.ID]; ok && tickAt.Add(u.interval/2).Before(due) {
				continue
			}
			u.nextDue[m.ID] = tickAt.Add(u.intervalFor(m))
			if snoozed[m.ProjectID] {
				m.InMaintenance = true
			}
			select {
			case jobs <- m:
				queued++
			case <-ctx.Done():
				cancelled = 1
				close(jobs)
				return
			}
		}
	}
	close(jobs)
	// Forget monitors that no longer exist, so the schedule cannot outgrow the
	// fleet on an instance that has been up for months.
	for id := range u.nextDue {
		if !seen[id] {
			delete(u.nextDue, id)
		}
	}
	// Wait for all workers to drain.
	for i := 0; i < u.concurrency; i++ {
		<-done
	}
	if queued > 0 {
		log.Printf("probes: ticked %d monitors", queued)
	}
}

// clock reads the current time through the injected clock, defaulting to
// time.Now for an Uptime built by struct literal in a test.
func (u *Uptime) clock() time.Time {
	if u.now == nil {
		return time.Now()
	}
	return u.now()
}

// intervalFor is how long until a monitor is due again: its own ExpectedEvery,
// floored at the tick period. The floor is honest about what the runner can
// deliver — a 10s interval on a 60s ticker would simply be probed every 60s,
// so promising otherwise would put a number in the UI that the prober never
// meets.
func (u *Uptime) intervalFor(m domain.PingMonitor) time.Duration {
	if m.ExpectedEvery < u.interval {
		return u.interval
	}
	return m.ExpectedEvery
}

// EffectiveInterval is how often a monitor is ACTUALLY probed: its configured
// ExpectedEvery, floored at the shortest interval the runner can deliver.
//
// Exported because anything that turns a count of failed samples into a span
// of wall clock — the status page's "52 min down", above all — must use the
// real cadence and not the configured one. A monitor asking for 15s is probed
// every 60s, so each of its samples stands for a minute; multiplying by 15s
// there would publish a quarter of the true downtime, in the unit readers
// trust most.
//
// Single-sourced with intervalFor on purpose: two copies of this floor is how
// the published number and the probe schedule drift apart.
func EffectiveInterval(every time.Duration) time.Duration {
	if every < minInterval {
		return minInterval
	}
	return every
}

func (u *Uptime) worker(ctx context.Context, jobs <-chan domain.PingMonitor, done chan<- struct{}, unmeasured *atomic.Int64) {
	for m := range jobs {
		// The pool is shared across orgs and the jobs channel carries monitors
		// from all of them, so the tenant scope belongs to the job, not to the
		// pool's context. Without this the probe result is written unscoped and
		// row-level security rejects it.
		u.probe(tenant.With(ctx, m.OrgID), m, unmeasured)
	}
	done <- struct{}{}
}

// lookup resolves a monitor's kind: the injected map in tests when set,
// otherwise the package registry.
func (u *Uptime) lookup(kind string) (Kind, bool) {
	if u.kinds != nil {
		k, ok := u.kinds[kind]
		return k, ok
	}
	return Lookup(kind)
}

// ConfigFor builds the config map a Kind's Probe (or Validate) reads. The
// "uptime" kind is the one monitor shape with typed PingMonitor columns
// instead of the generic Config map — those columns predate the registry —
// so its cfg is assembled from them here; every other kind reads m.Config
// directly. Exported so callers outside this package (the monitors API and
// HTML handlers validating an uptime row before it is stored, the UptimeDown
// trigger naming a failing monitor's target) build the exact same cfg the
// runner probes against.
func ConfigFor(m domain.PingMonitor) map[string]string {
	if m.Kind != "uptime" {
		return m.Config
	}
	return map[string]string{
		"url":             m.URL,
		"method":          m.Method,
		"expected_status": strconv.Itoa(m.ExpectedStatus),
		"timeout_seconds": strconv.Itoa(m.TimeoutSeconds),
		"body_contains":   m.BodyContains,
	}
}

func (u *Uptime) probe(ctx context.Context, m domain.PingMonitor, unmeasured *atomic.Int64) {
	kind, ok := u.lookup(m.Kind)
	if !ok {
		// Tick only ever queues rows whose kind Lookup succeeded; reaching
		// here would mean the registry changed mid-tick, which init()-time
		// registration never does. Defensive, not expected to run.
		// Our registry, not their service: a kind that vanished under a
		// rolled-back binary must not read as the target being down.
		u.record(ctx, m, Result{Status: StatusUnknown, Detail: "unknown kind " + m.Kind})
		return
	}

	// Tests that build an Uptime by struct literal (bypassing NewUptime and
	// WithPolicy/WithTransport) leave env at its zero value; fall back to
	// the client that literal always sets so those tests keep exercising
	// the real HTTP path.
	env := u.env
	if env.HTTP == nil {
		env.HTTP = u.httpClient
	}
	if env.Timeout <= 0 {
		env.Timeout = defaultTimeout
	}

	res := u.runProbe(ctx, kind, env, ConfigFor(m))
	if res.Status == StatusUnknown && unmeasured != nil {
		unmeasured.Add(1)
	}
	u.record(ctx, m, res)
}

// runProbe calls a Kind's Probe with a recover: a bug in one kind (including
// a third-party one added later) must fail that one monitor, not crash the
// worker pool and take every other monitor's probing down with it.
func (u *Uptime) runProbe(ctx context.Context, k Kind, env Env, cfg map[string]string) (res Result) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("probes: kind panicked", "kind", k.Name(), "panic", r)
			// A bug in our probe code says nothing about the target.
			res = Result{Status: StatusUnknown, Detail: "probe panicked"}
		}
	}()
	return k.Probe(ctx, env, cfg)
}

func (u *Uptime) record(ctx context.Context, m domain.PingMonitor, res Result) {
	ev := &domain.PingEvent{
		OrgID:      m.OrgID,
		MonitorID:  m.ID,
		Excluded:   m.InMaintenance,
		Timestamp:  time.Now().UTC(),
		Status:     res.Status,
		DurationMS: res.DurationMS,
		SourceIP:   "probe",
		Detail:     res.Detail,
	}
	if err := u.bus.PublishPing(ctx, ev); err != nil {
		slog.Error("probes: record ping failed", "org", m.OrgID, "monitor", m.ID, "err", err)
	}
	// Capture leaf cert NotAfter for HTTPS targets. Use a detached context so
	// a cancelled parent doesn't drop the write — the probe is already done.
	if res.TLSExpiresAt != nil {
		_ = u.monitors.UpdateMonitorTLSExpiry(
			tenant.With(context.Background(), m.OrgID), m.OrgID, m.ID, res.TLSExpiresAt)
	}
}
