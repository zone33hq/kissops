// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Rules is the diagnosis set. Every entry here exists because the condition it
// names has already cost real time on a real deployment — this is a list of
// scars, not a list of ideas.
func Rules() []Rule {
	return []Rule{
		// First, because it decides what the rest of the report is worth: if
		// the application never started, most of the bundle was never
		// collected and most rules below could not run.
		{Name: "app_build", Fn: ruleAppBuild},
		{Name: "migration_gap", Fn: ruleMigrationGap},
		{Name: "schema_drift", Fn: ruleSchemaDrift},
		{Name: "prune_stall", Fn: rulePruneStall},
		{Name: "compact_failed", Fn: ruleCompactFailed},
		{Name: "partition_default_rows", Fn: rulePartitionDefaultRows},
		{Name: "uptime_tick_overrun", Fn: ruleUptimeTickOverrun},
		{Name: "outbound_proxy", Fn: ruleOutboundProxy},
		{Name: "db_pool_wait", Fn: ruleDBPoolWait},
		{Name: "volume_perms", Fn: ruleVolumePerms},
		{Name: "clock_skew", Fn: ruleClockSkew},
		{Name: "worker_silent", Fn: ruleWorkerSilent},
	}
}

type migrationsFile struct {
	Embedded []int `json:"embedded"`
	Applied  []int `json:"applied"`
	Missing  []int `json:"missing"`
}

type storageFile struct {
	Dialect               string `json:"dialect"`
	MaxOpenConns          int    `json:"max_open_conns"`
	WaitCount             int64  `json:"wait_count"`
	WaitDurationMS        int64  `json:"wait_duration_ms"`
	IntegrityCheck        string `json:"integrity_check"`
	IntegrityCheckSkipped bool   `json:"integrity_check_skipped"`
}

type logsFile struct {
	CountedSince time.Time `json:"counted_since"`
	Sites        []struct {
		Site  string `json:"site"`
		Count int64  `json:"count"`
	} `json:"sites"`
	Workers []struct {
		Name    string           `json:"name"`
		At      time.Time        `json:"at"`
		ErrType string           `json:"err_type"`
		Fields  map[string]int64 `json:"fields"`
	} `json:"workers"`
}

// runtimeFile is the subset of runtime.json ruleWorkerSilent needs: how long
// this process has been alive, so a missing heartbeat can be told apart from
// one that has not had its first chance yet.
type runtimeFile struct {
	UptimeSecond int64 `json:"uptime_second"`
}

// firstPassGrace is how long a freshly booted server gets before a missing
// heartbeat counts as silence rather than "hasn't run yet".
//
// internal/app/workers.go schedules each worker's first pass on its own
// delay after Run starts: escalator at 10s, evaluator at 15s, uptime at 30s,
// pruner at 60s. 60s is the slowest of the four, so this is that plus a
// margin for scheduling jitter under load — not the workers' steady-state
// periods, which is a different number entirely (the pruner's is 24h) and
// answers a different question (see the comment on ruleWorkerSilent).
const firstPassGrace = 2 * time.Minute

func decode[T any](p *Parsed, name string) (T, bool) {
	var v T
	body, ok := p.Files[name]
	if !ok {
		return v, false
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return v, false
	}
	return v, true
}

// notEvaluated is the verdict for a rule whose input is not in the bundle.
//
// It exists because the alternative — StatusOK — is a lie an operator cannot
// detect. A degraded bundle contains none of the database files, so five of
// the seven rules used to report a pass they had never evaluated, and the
// resulting checks.json said the install was fine.
func notEvaluated(name string) Finding {
	return Finding{
		Status: StatusUnknown,
		Detail: "not evaluated: " + name + " is not in this bundle",
	}
}

// notEvaluatedProcessLocal is the verdict for a rule that reads worker
// heartbeats on a bundle that was not collected from the running server.
//
// selfstat's counters are process-local, and the one-shot support-bundle
// command starts no workers, so the heartbeat list is empty on every CLI
// bundle from every install — healthy or not. Reading anything into that
// emptiness, in either direction, is guesswork.
func notEvaluatedProcessLocal(what string) Finding {
	return Finding{
		Status: StatusUnknown,
		Detail: "not evaluated: " + what + " is read from worker heartbeats, which are process-local; " +
			"this bundle was not collected from the running server, so its heartbeat list is empty on every install",
	}
}

// ruleAppBuild reports the one condition no other rule can see: this install
// will not start.
//
// Manifest.Degraded says that happened; it does not say how much of the
// bundle survived it, and the two are not the same question. A configuration
// that will not load sets Degraded even when storage opened perfectly and
// every collector ran — so the detail is chosen from what the bundle actually
// contains, not from the flag alone. Claiming "no migration state, no schema,
// no storage statistics" three lines above a passing migration_gap is the
// same class of untruth this rule exists to prevent.
//
// migrations.json stands in for "the database collectors ran": it is the
// first thing a working handle produces and the first thing missing without
// one. That avoids a second manifest field for a distinction the files
// already make.
//
// The reason for the failure is deliberately not available here — see
// Manifest.Degraded.
func ruleAppBuild(p *Parsed) Finding {
	if !p.Manifest.Degraded {
		return Finding{Status: StatusOK, Detail: "the application started, so every collector was able to run"}
	}
	const remedy = "The reason is on the terminal that ran this command, and in the server log. It is not in this bundle on purpose: " +
		"a startup error quotes the database URL, file path or configuration value it failed on. Read it there and send it separately if you choose to."
	if _, collected := p.Files["migrations.json"]; collected {
		return Finding{
			Status: StatusFail,
			Detail: "this install will not start — but collection itself succeeded, so the rest of this bundle was gathered normally " +
				"and the findings below were evaluated against the real database",
			Remedy: remedy,
		}
	}
	return Finding{
		Status: StatusFail,
		Detail: "the application did not start, so this bundle covers only what could be collected without it — " +
			"no migration state, no schema, no storage statistics, and every rule that reads one of those is unknown below",
		Remedy: remedy,
	}
}

func ruleMigrationGap(p *Parsed) Finding {
	m, ok := decode[migrationsFile](p, "migrations.json")
	if !ok {
		return notEvaluated("migrations.json")
	}
	if len(m.Missing) == 0 {
		return Finding{Status: StatusOK, Detail: fmt.Sprintf("%d migrations, none missing", len(m.Embedded))}
	}
	return Finding{
		Status: StatusFail,
		Detail: fmt.Sprintf("migrations recorded as applied are missing: %v", m.Missing),
		Remedy: "Restart the server: the runner is membership-based and applies any missing version on boot. If they stay missing, the migration itself is failing — check the startup log.",
	}
}

func ruleSchemaDrift(p *Parsed) Finding {
	m, ok := decode[migrationsFile](p, "migrations.json")
	if !ok {
		return notEvaluated("migrations.json")
	}
	if len(m.Applied) == 0 || len(m.Embedded) == 0 {
		// Nothing to compare. An empty applied list is a database that has
		// never been migrated, and an empty embedded list is a binary with no
		// migrations at all — neither is drift, and neither is a pass.
		return Finding{
			Status: StatusUnknown,
			Detail: fmt.Sprintf("not evaluated: migrations.json lists %d embedded and %d applied versions, so there is nothing to compare",
				len(m.Embedded), len(m.Applied)),
		}
	}
	maxApplied, maxEmbedded := m.Applied[len(m.Applied)-1], m.Embedded[len(m.Embedded)-1]
	if maxApplied <= maxEmbedded {
		return Finding{Status: StatusOK}
	}
	return Finding{
		Status: StatusFail,
		Detail: fmt.Sprintf("database is at migration %d, this binary carries %d", maxApplied, maxEmbedded),
		Remedy: "The binary is older than the database — a rollback left the data ahead of the code. Deploy the newer build.",
	}
}

// rulePruneStall's thresholds and remedy assume a single SQLite connection
// the prune holds for the whole statement — true on SQLite, false on
// Postgres, where the pool is 25 connections deep and a long pass (now
// including this branch's partition drops) blocks nothing. decode[storageFile]
// is the same way ruleVolumePerms reads the dialect; a missing or unreadable
// storage.json leaves dialect == "", which keeps exactly today's SQLite-
// shaped behaviour — this rule shipped before storage.json carried a dialect
// at all, and a bundle that cannot say otherwise must not silently switch to
// the lenient Postgres rule.
func rulePruneStall(p *Parsed) Finding {
	l, ok := decode[logsFile](p, "logs.json")
	if !ok {
		return notEvaluated("logs.json")
	}
	if p.Manifest.Source != "server" {
		return notEvaluatedProcessLocal("the last prune's duration")
	}
	s, _ := decode[storageFile](p, "storage.json")
	isPostgres := s.Dialect == "postgres"

	seen := false
	for _, w := range l.Workers {
		if w.Name != "pruner" {
			continue
		}
		seen = true
		ms := w.Fields["duration_ms"]
		if ms <= 30000 {
			if ms > 5000 && !isPostgres {
				return Finding{
					Status: StatusWarn,
					Detail: fmt.Sprintf("the last prune took %dms", ms),
					Remedy: "Not yet blocking, but watch it: if this keeps climbing toward 30s, requests will start queueing behind it on the single SQLite connection.",
				}
			}
			continue
		}
		detail := fmt.Sprintf("the last prune took %ds and deleted %d rows", ms/1000, w.Fields["rows_pruned"])
		if isPostgres {
			return Finding{
				Status: StatusWarn,
				Detail: detail,
				Remedy: fmt.Sprintf("the daily retention pass took %ds on Postgres; it does not block requests here, but check partition drops and per-org deletes — "+
					"the pruner heartbeat's partitions_dropped and rows_pruned show where the time went", ms/1000),
			}
		}
		return Finding{
			Status: StatusFail,
			Detail: detail,
			Remedy: "The prune runs on the single SQLite connection and blocks every request while it holds it. Lower the prune chunk size so each batch releases the connection.",
		}
	}
	if !seen {
		// The pruner ticks every 24h, so on a server that booted recently
		// there is simply no prune to measure yet. worker_silent is the rule
		// that owns "a heartbeat never arrived"; this one stays quiet rather
		// than reporting a duration it never saw.
		return Finding{Status: StatusUnknown, Detail: "not evaluated: no pruner heartbeat in this bundle, so there is no prune duration to measure"}
	}
	return Finding{Status: StatusOK}
}

// The three rules below read the heartbeats the maintenance_stalled alert
// reads in-process (selfstat.Stalls).
// This package imports nothing of ours, so the conditions are restated here:
// keep them in step with selfstat/stalls.go.

// latestBeat returns the named worker's heartbeat from logs.json, or a
// not-evaluated Finding when there is none to judge.
func latestBeat(p *Parsed, name, what string) (beat struct {
	ErrType string
	Fields  map[string]int64
}, missing *Finding) {
	l, ok := decode[logsFile](p, "logs.json")
	if !ok {
		f := notEvaluated("logs.json")
		return beat, &f
	}
	if p.Manifest.Source != "server" {
		f := notEvaluatedProcessLocal(what)
		return beat, &f
	}
	for _, w := range l.Workers {
		if w.Name == name {
			beat.ErrType, beat.Fields = w.ErrType, w.Fields
			return beat, nil
		}
	}
	f := Finding{Status: StatusUnknown, Detail: "not evaluated: no " + name + " heartbeat yet, so there is no pass to judge"}
	return beat, &f
}

// ruleCompactFailed: the daily compaction (SQLite: hand freed pages back and
// truncate the WAL) failed on its last pass.
func ruleCompactFailed(p *Parsed) Finding {
	b, missing := latestBeat(p, "pruner", "the last compaction")
	if missing != nil {
		return *missing
	}
	if b.Fields["compact_failed"] == 1 {
		return Finding{
			Status: StatusFail,
			Detail: "the last compaction failed",
			Remedy: "The database file is not giving freed space back and its write-ahead log is not truncated. The server log has the error (\"retention: compact failed\"); disk usage will keep growing until it succeeds.",
		}
	}
	return Finding{Status: StatusOK}
}

// rulePartitionDefaultRows: Postgres day partitions are not being created
// ahead of ingest, or rows already landed in a default partition, where
// retention cannot drop them by day.
func rulePartitionDefaultRows(p *Parsed) Finding {
	s, ok := decode[storageFile](p, "storage.json")
	if !ok {
		return notEvaluated("storage.json")
	}
	if s.Dialect != "postgres" {
		return Finding{Status: StatusOK, Detail: "not applicable: only Postgres stores events in day partitions"}
	}
	b, missing := latestBeat(p, "partitions", "partition upkeep")
	if missing != nil {
		return *missing
	}
	switch {
	case b.ErrType != "":
		return Finding{
			Status: StatusFail,
			Detail: "creating the next days' partitions failed (" + b.ErrType + ")",
			Remedy: "New rows are landing in the default partitions. The server log has the error (\"partitions: ensure failed\"); fix it before the default partitions grow.",
		}
	case b.Fields["default_rows"] > 0:
		return Finding{
			Status: StatusFail,
			Detail: fmt.Sprintf("%d rows are in a default partition", b.Fields["default_rows"]),
			Remedy: "A day's partition was missing when those rows arrived. Retention cannot drop them by day, so they are only removed by row deletes; check why partition creation fell behind.",
		}
	}
	return Finding{Status: StatusOK}
}

// ruleUptimeTickOverrun: a pass of uptime probes took longer than its
// interval. The ticker drops a tick that is still running, so every monitor —
// the healthy ones included — is then checked late.
func ruleUptimeTickOverrun(p *Parsed) Finding {
	b, missing := latestBeat(p, "uptime", "the last uptime pass")
	if missing != nil {
		return *missing
	}
	period, took := b.Fields["period_ms"], b.Fields["duration_ms"]
	if period <= 0 || b.Fields["cancelled"] == 1 {
		return Finding{Status: StatusUnknown, Detail: "not evaluated: the last uptime pass was cut short or carries no interval"}
	}
	detail := fmt.Sprintf("the last pass took %.1fs of its %ds interval", float64(took)/1000, period/1000)
	switch {
	case took > period:
		return Finding{
			Status: StatusFail,
			Detail: detail,
			Remedy: "Passes are being skipped, so every monitor is checked late. Many targets are timing out at once: lower their timeouts, or look at what makes them slow.",
		}
	case took > period/2:
		return Finding{
			Status: StatusWarn,
			Detail: detail,
			Remedy: "Close to the interval: a few more slow targets and passes start being skipped.",
		}
	}
	return Finding{Status: StatusOK, Detail: detail}
}

// ruleOutboundProxy: the outbound proxy (KISSOPS_OUTBOUND_PROXY) refused
// probes on the last uptime pass, or could not be reached at all. Those
// monitors read "not measured" — never down — so nothing else would say so.
// The heartbeat holds counts only; the hosts are in the server log.
func ruleOutboundProxy(p *Parsed) Finding {
	b, missing := latestBeat(p, "uptime", "the last uptime pass")
	if missing != nil {
		return *missing
	}
	proxied, ok := b.Fields["proxied"]
	if !ok {
		return Finding{Status: StatusOK, Detail: "not applicable: no outbound proxy is set"}
	}
	refused, unreachable := b.Fields["proxy_refused"], b.Fields["proxy_unreachable"]
	switch {
	case proxied > 0 && unreachable == proxied:
		return Finding{
			Status: StatusWarn,
			Detail: fmt.Sprintf("the outbound proxy could not be reached for any of the last pass's %d proxied probes", proxied),
			Remedy: "Every monitor behind the proxy reads \"not measured\". Check that the proxy in KISSOPS_OUTBOUND_PROXY is running and reachable from this host.",
		}
	case refused > 0:
		return Finding{
			Status: StatusWarn,
			Detail: fmt.Sprintf("the outbound proxy refused %d of the last pass's %d proxied probes", refused, proxied),
			Remedy: "Those monitors read \"not measured\". The server log names each refused host (\"netguard: outbound proxy refused\"): add them to the proxy's allowlist, or to KISSOPS_OUTBOUND_NO_PROXY if this host reaches them directly.",
		}
	}
	return Finding{Status: StatusOK, Detail: fmt.Sprintf("%d probes went through the outbound proxy on the last pass", proxied)}
}

// dbPoolWaitWarnMeanMS and dbPoolWaitFailMeanMS are the thresholds
// ruleDBPoolWait judges, both on the mean wait for a database connection.
//
// The mean is the only number in sql.DBStats that does not grow with uptime:
// WaitCount and WaitDuration are cumulative for the life of the pool and
// never reset. Every earlier version of this rule judged one of those totals
// and false-alarmed on volume alone — six sub-millisecond handoffs at boot
// (66b5818), then a busy SQLite box whose 7,009 waits of 1.6ms each crossed
// a 10s total ten minutes after a deploy (2026-10-07). No threshold on a
// total can tell many tiny waits from one long stall, so this rule no longer
// tries.
//
// Non-goal, deliberately: a rare long stall on a box that has been up for
// days is averaged away here and this rule reports OK. The stall that matters
// — a prune holding the single SQLite connection — is prune_stall's finding,
// and a worker frozen behind the pool is worker_silent's.
const (
	// A tenth of a second is where a connection handoff stops being
	// bookkeeping and becomes a stall a person can feel in a page load.
	dbPoolWaitWarnMeanMS = 100
	// A second per request, on average, is a pool that is not keeping up.
	dbPoolWaitFailMeanMS = 1000
)

func ruleDBPoolWait(p *Parsed) Finding {
	s, ok := decode[storageFile](p, "storage.json")
	if !ok {
		return notEvaluated("storage.json")
	}
	if p.Manifest.Source != "server" {
		// The pool these statistics come from was opened seconds ago by this
		// one-shot command and has served nothing but the bundle's own
		// collectors. Its wait counters are arithmetic, not a finding: they
		// say nothing about the pool the server runs on, whatever they hold.
		return Finding{
			Status: StatusUnknown,
			Detail: "not evaluated: this bundle was not collected from the running server, so the pool statistics are from a pool opened seconds ago by the bundle command itself",
		}
	}

	var meanMS int64
	if s.WaitCount > 0 {
		meanMS = s.WaitDurationMS / s.WaitCount
	}
	detail := fmt.Sprintf("%d requests waited for a database connection, %dms on average (pool size %d)",
		s.WaitCount, meanMS, s.MaxOpenConns)

	switch {
	case meanMS >= dbPoolWaitFailMeanMS:
		return Finding{
			Status: StatusFail,
			Detail: detail,
			Remedy: "Requests wait about a second each for a database connection, which looks exactly like a hung server. Find what holds a connection for seconds at a time — a prune, a report query or a migration are the usual answers.",
		}
	case meanMS >= dbPoolWaitWarnMeanMS:
		return Finding{
			Status: StatusWarn,
			Detail: detail,
			Remedy: "Requests spend a noticeable time waiting for a database connection. Find what holds one long enough to be felt — a prune, a report query or a migration are the usual answers.",
		}
	default:
		return Finding{Status: StatusOK, Detail: detail}
	}
}

func ruleVolumePerms(p *Parsed) Finding {
	s, ok := decode[storageFile](p, "storage.json")
	if !ok {
		return notEvaluated("storage.json")
	}
	if s.IntegrityCheckSkipped {
		// The live Instance page sets this: PRAGMA integrity_check scans the
		// whole database on the single SQLite connection, so collectStorage
		// did not run it here. This must never read as StatusOK — the page
		// has no evidence either way.
		return Finding{
			Status: StatusUnknown,
			Detail: "not evaluated on the live page: PRAGMA integrity_check scans the whole database on the single SQLite connection — download the support bundle to run it",
		}
	}
	if s.IntegrityCheck == "" {
		// PRAGMA integrity_check is SQLite-only, so storage.json from a
		// Postgres install never carries one. That is not a clean bill of
		// health for the volume — it is the absence of the only evidence
		// this rule knows how to read.
		return Finding{
			Status: StatusUnknown,
			Detail: fmt.Sprintf("not evaluated: storage.json (dialect %q) carries no integrity_check — PRAGMA integrity_check is SQLite-only", s.Dialect),
		}
	}
	if s.IntegrityCheck == "ok" {
		return Finding{Status: StatusOK, Detail: "PRAGMA integrity_check returned ok"}
	}
	return Finding{
		Status: StatusFail,
		Detail: "PRAGMA integrity_check did not return ok",
		Remedy: "The database file is damaged or unwritable. On a distroless image the bind-mounted data directory must be owned by UID 65532, or the server cannot write it.",
	}
}

func ruleClockSkew(p *Parsed) Finding {
	l, ok := decode[logsFile](p, "logs.json")
	if !ok {
		return notEvaluated("logs.json")
	}
	if p.Manifest.Source != "server" {
		return notEvaluatedProcessLocal("clock skew")
	}
	dated := 0
	for _, w := range l.Workers {
		if w.At.IsZero() {
			continue
		}
		dated++
		// Only a beat dated after the bundle itself is unambiguous evidence
		// the clock moved. A beat in the past is indistinguishable from a
		// worker with a long period (the pruner ticks every 24h) or one that
		// has simply stopped — worker_silent already covers a beat that
		// never arrives, and staleness is a different question from skew.
		if d := w.At.Sub(p.Manifest.GeneratedAt); d > time.Minute {
			return Finding{
				Status: StatusWarn,
				Detail: fmt.Sprintf("worker %q last ran %s after the bundle was written", w.Name, d),
				Remedy: "Check the host clock and NTP. A heartbeat timestamped after the bundle itself means the clock moved, and escalation policies are evaluated against wall-clock time — so skew silently changes when people get paged.",
			}
		}
	}
	if dated == 0 {
		// The rule compares heartbeat timestamps against the bundle's own.
		// With no dated heartbeat there is no comparison to make, and the
		// host clock is simply unobserved.
		return Finding{Status: StatusUnknown, Detail: "not evaluated: no dated worker heartbeat in this bundle to compare against its timestamp"}
	}
	return Finding{Status: StatusOK, Detail: fmt.Sprintf("%d worker heartbeats, none dated after the bundle itself", dated)}
}

func ruleWorkerSilent(p *Parsed) Finding {
	// Worker heartbeats are selfstat counters, and selfstat is process-local:
	// only the running server process (StartWorkers) ever ticks them. The
	// one-shot support-bundle / support-bundle --check command starts no
	// workers, so every heartbeat is absent on every CLI bundle regardless of
	// the install's health — reporting that as a warning would be a false
	// alarm on the only entry point most self-hosted operators ever run.
	//
	// StatusUnknown, not StatusOK: the short circuit means the rule did not
	// run, and printing it among the passes let a CLI check claim a healthy
	// worker fleet it had never looked at. A server bundle taken in the
	// firstPassGrace window after boot gets the same StatusUnknown treatment
	// below, for the same reason: silence that has not had a chance to
	// become anything else is not evidence.
	//
	// Beyond "has this name appeared at all" (selfstat.Beats()'s
	// latest-per-worker record), this rule also asks "is that latest beat
	// recent enough" — a worker that completes one pass and then hangs
	// forever must not keep reading as fine off its one old beat. That needs
	// each worker's own period: the pruner ticks every 24h and the escalator
	// every 10s, so a single fixed staleness threshold would repeat
	// clock_skew's exact mistake (see its comment) in the opposite direction.
	// Every selfstat.Beat call site now records its own period as
	// fields["period_ms"], so this rule reads it back rather than importing
	// internal/app/workers.go's constants — which would break the
	// import-purity this package exists to keep.
	//
	// The two questions ("never beaten" and "beaten but stale") are answered
	// for disjoint sets of workers — a worker cannot be in both — and are
	// reported together in one finding rather than one short-circuiting the
	// other. A worker that never beat and a *different* worker that beat once
	// and then hung are both broken at the same time on a real box; returning
	// on the first one found and never computing the second would report
	// StatusWarn either way, but silently drop the second worker's name (and,
	// if that worker were the escalator, its alerts-specific remedy) from the
	// Detail an operator is reading to decide what to fix.
	if p.Manifest.Source != "server" {
		return notEvaluatedProcessLocal("worker liveness")
	}
	l, ok := decode[logsFile](p, "logs.json")
	if !ok {
		return notEvaluated("logs.json")
	}
	want := map[string]bool{"pruner": false, "escalator": false, "evaluator": false, "uptime": false}
	type lastBeat struct {
		at     time.Time
		fields map[string]int64
	}
	beats := make(map[string]lastBeat, len(want))
	for _, w := range l.Workers {
		if _, tracked := want[w.Name]; tracked {
			want[w.Name] = true
			beats[w.Name] = lastBeat{at: w.At, fields: w.Fields}
		}
	}
	var silent []string
	for name, seen := range want {
		if !seen {
			silent = append(silent, name)
		}
	}
	if len(silent) > 0 {
		sort.Strings(silent)

		// A bundle downloaded moments after a restart — the most common time
		// an operator downloads one at all, having just applied a fix and
		// wanting to confirm the box is healthy — finds every worker silent
		// by construction: selfstat's heartbeats are wiped by the restart,
		// and nothing has had time to tick yet. Warning here trains an
		// operator to ignore this rule, the same false-signal failure
		// clock_skew had (a fixed tolerance against a 24h-period worker) and
		// worker_silent itself had against every CLI bundle before
		// Manifest.Source existed. If runtime.json is missing or unreadable,
		// this cannot be told apart from genuine silence, so it falls through
		// to the warning below rather than staying silent about a rule it can
		// no longer evaluate correctly.
		//
		// This is the one case that still returns early rather than joining
		// the merged report below: a process this young cannot be trusted to
		// tell "genuinely stuck" apart from "hasn't had its first chance yet"
		// for the workers that HAVE beaten either, so there is nothing solid
		// to merge a staleness verdict with.
		if rt, ok := decode[runtimeFile](p, "runtime.json"); ok {
			if uptime := time.Duration(rt.UptimeSecond) * time.Second; uptime < firstPassGrace {
				return Finding{
					Status: StatusUnknown,
					Detail: fmt.Sprintf("not evaluated yet: no heartbeat from %v, but this process has been up only %s — "+
						"each worker's first pass is scheduled within %s of boot", silent, uptime, firstPassGrace),
				}
			}
		}
	}

	// Ask whether each worker that HAS beaten did so recently enough, using
	// its own declared period rather than one fixed number — see the comment
	// at the top of this function for why a fixed threshold is wrong here.
	// This runs regardless of whether `silent` is empty: a worker that never
	// beat and a different worker that beat once and went stale are not the
	// same worker, and the second must not go unreported just because the
	// first was found first.
	//
	// staleTolerance is 3x the period: enough to absorb one missed tick plus
	// scheduling jitter without waiting for a second full period to pass
	// before saying anything.
	const staleTolerance = 3
	type staleWorker struct {
		name string
		desc string
	}
	var stale []staleWorker
	var unjudged []string
	for name, b := range beats {
		periodMS, ok := b.fields["period_ms"]
		if !ok || periodMS <= 0 {
			// No period recorded: an older bundle written before this field
			// existed, or a worker that has not yet been updated to send it.
			// Skipped, not warned about — a bundle from a previous build must
			// not start reporting faults the moment the analyzer is upgraded.
			// Named in the Detail below, though: without that, a bundle whose
			// four workers all last beat six hours ago reads as a clean pass
			// with nothing to read, which is how this rule's two earlier
			// false-signal defects looked from the operator's side.
			unjudged = append(unjudged, name)
			continue
		}
		period := time.Duration(periodMS) * time.Millisecond
		behind := p.Manifest.GeneratedAt.Sub(b.at)
		if behind > staleTolerance*period {
			stale = append(stale, staleWorker{
				name: name,
				desc: fmt.Sprintf("%s last beat %s ago (period %s)", name, behind, period),
			})
		}
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].name < stale[j].name })
	sort.Strings(unjudged)

	// unjudgedClause names the workers whose staleness could not be judged,
	// so a pass says what it actually looked at. Unreachable for any shipped
	// build — every selfstat.Beat call site records period_ms — but it is
	// exactly the shape a fifth worker added without one would take, and the
	// cost of that mistake is a bundle that says "ok" about a worker nothing
	// examined.
	unjudgedClause := ""
	if len(unjudged) > 0 {
		unjudgedClause = fmt.Sprintf("staleness not judged for %v: their heartbeats carry no period_ms", unjudged)
	}

	if len(silent) == 0 && len(stale) == 0 {
		if unjudgedClause == "" {
			return Finding{Status: StatusOK, Detail: "every worker has beaten within its own period"}
		}
		return Finding{
			Status: StatusOK,
			Detail: "every worker has beaten at least once; " + unjudgedClause,
		}
	}

	// Union the two axes into one finding. Either half may be empty — a
	// bundle can have a never-beaten worker with no stale one, or vice versa
	// — so each clause is built only when it applies, rather than printing
	// "no heartbeat from: []" or an empty stale list.
	var details []string
	var remedies []string
	stalledEscalator := false
	if len(silent) > 0 {
		details = append(details, fmt.Sprintf("no heartbeat from: %v", silent))
		remedies = append(remedies, "These workers have not completed a pass since the process started, and it has been up longer than every worker's first-pass delay — one of them is stuck.")
		for _, name := range silent {
			if name == "escalator" {
				stalledEscalator = true
			}
		}
	}
	if len(stale) > 0 {
		descs := make([]string, len(stale))
		for i, s := range stale {
			descs[i] = s.desc
			if s.name == "escalator" {
				stalledEscalator = true
			}
		}
		details = append(details, fmt.Sprintf("stale heartbeat, no update in over %dx its own period: %v", staleTolerance, descs))
		remedies = append(remedies, "These workers have beaten before but have gone stale well past their own period — check the server log for a stuck pass or a panic mid-tick.")
	}
	if unjudgedClause != "" {
		// Same reason as on the passing path: a warning that names two
		// workers must not leave the operator assuming the other two were
		// examined and found healthy.
		details = append(details, unjudgedClause)
	}
	if stalledEscalator {
		// Whether the escalator never beat at all or beat once and then
		// hung, the operator impact is the same, so this applies to either
		// half of the union.
		remedies = append(remedies, "A stalled escalator means alerts are not reaching anyone.")
	}
	return Finding{
		Status: StatusWarn,
		Detail: strings.Join(details, "; "),
		Remedy: strings.Join(remedies, " "),
	}
}
