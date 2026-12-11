// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// OrgLister and ProjectLister are the two reads the worker needs from the
// meta store, declared here so the worker can be driven by fakes.
type OrgLister interface {
	ListOrgIDs(ctx context.Context) ([]domain.OrgID, error)
}
type ProjectLister interface {
	ListProjectIDs(ctx context.Context, orgID domain.OrgID) ([]domain.ProjectID, error)
}

// WorkerDeps is everything the tiering worker touches.
type WorkerDeps struct {
	Orgs       OrgLister
	Projects   ProjectLister
	Source     domain.LogArchiveSource
	Manifest   domain.ArchiveManifest
	Dests      domain.ArchiveDestStore
	Lease      domain.ArchiveLease
	Resolver   *Resolver
	OpenBucket func(domain.ArchiveDest) (domain.ObjectStore, error)
	EnvHealth  *EnvHealth
	// Entitled reports whether an org's plan includes the archive, or an
	// error when that could not be determined. nil means every org is
	// entitled, which is what a self-hosted instance wants. The decision
	// lives in internal/plan; this package must not import it, so the
	// caller passes a closure. Unlike Guard.Entitled and HealthView.Entitled,
	// a lookup error here is safe to treat the same as "not entitled": the
	// worker only ever skips an org, so an error and a false both mean
	// "read and upload nothing this tick, try again next tick" — there is
	// no fail-open/fail-closed distinction to get wrong.
	Entitled func(orgID domain.OrgID) (bool, error)
}

// WorkerOptions tunes the worker. Zero values take the defaults in NewWorker.
type WorkerOptions struct {
	Interval     time.Duration // 15m
	SealLag      time.Duration // 1h
	HoursPerTick int           // 48 per (project, category)
	LeaseTTL     time.Duration // 2 * Interval
	Holder       string        // hostname:pid
	TempDir      string        // os.TempDir()
	// MaxTickDuration bounds one tick's wall time: 48 hours per partition can
	// be dozens of streaming queries, and on SQLite they all run on the
	// instance's only connection. Past the budget the tick stops dispatching
	// new hours and the backlog drains on the next one. 5m by default; at
	// least one hour is always attempted, so a backlog cannot stall outright.
	MaxTickDuration time.Duration
}

// TickReport is what one tick did, for logs and tests.
type TickReport struct {
	Skipped  bool // lease held elsewhere
	Uploaded int
	Failed   int
}

// Worker copies sealed hours into the bucket. One instance runs it at a time.
type Worker struct {
	deps WorkerDeps
	opts WorkerOptions
}

func NewWorker(deps WorkerDeps, opts WorkerOptions) *Worker {
	if opts.Interval <= 0 {
		opts.Interval = 15 * time.Minute
	}
	if opts.SealLag <= 0 {
		opts.SealLag = time.Hour
	}
	if opts.HoursPerTick <= 0 {
		opts.HoursPerTick = 48
	}
	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = 2 * opts.Interval
	}
	if opts.Holder == "" {
		h, _ := os.Hostname()
		opts.Holder = fmt.Sprintf("%s:%d", h, os.Getpid())
	}
	if opts.TempDir == "" {
		opts.TempDir = os.TempDir()
	}
	if opts.MaxTickDuration <= 0 {
		opts.MaxTickDuration = 5 * time.Minute
	}
	return &Worker{deps: deps, opts: opts}
}

// Run ticks every Interval, first tick 5 minutes after start, until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	select {
	case <-time.After(5 * time.Minute):
	case <-ctx.Done():
		return
	}
	t := time.NewTicker(w.opts.Interval)
	defer t.Stop()
	for {
		rep := w.Tick(ctx, time.Now().UTC())
		if !rep.Skipped && (rep.Uploaded > 0 || rep.Failed > 0) {
			log.Printf("archive: uploaded=%d failed=%d", rep.Uploaded, rep.Failed)
		}
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

// Tick does one pass over every org. It is exported for tests and for a
// future admin trigger.
func (w *Worker) Tick(ctx context.Context, now time.Time) TickReport {
	var rep TickReport
	// Unscoped by design — instance-wide: the fan-out driver has no tenant of
	// its own; it is what decides which tenants there are to fan out to. The
	// lease is instance-wide too, one tiering run at a time across every org.
	sys := tenant.AsSystem(ctx)
	if w.deps.Lease != nil {
		ok, err := w.deps.Lease.AcquireLease(sys, "tiering", w.opts.Holder, w.opts.LeaseTTL, now)
		if err != nil {
			slog.Error("archive: acquire lease failed, tick skipped", "err", err)
			rep.Skipped = true
			return rep
		}
		if !ok {
			rep.Skipped = true
			return rep
		}
	}
	orgIDs, err := w.deps.Orgs.ListOrgIDs(sys)
	if err != nil {
		slog.Error("archive: list orgs failed", "err", err)
		return rep
	}
	gate := &tickGate{w: w, sys: sys, deadline: time.Now().Add(w.opts.MaxTickDuration), renewedAt: time.Now()}
	for _, orgID := range orgIDs {
		octx := tenant.With(ctx, orgID)
		up, failed := w.tickOrg(octx, orgID, now, gate)
		rep.Uploaded += up
		rep.Failed += failed
	}
	return rep
}

// tickGate bounds one tick. It stops dispatching hours once MaxTickDuration is
// spent — a tick that holds SQLite's only connection through dozens of hours
// starves everything else on the instance — and renews the lease along the way
// so a long tick cannot outlive its TTL and have a second instance start a
// second tiering run underneath it.
type tickGate struct {
	w *Worker
	// sys is Tick's already-unscoped context, carried so the lease renewal
	// reuses the tick's single escape hatch instead of opening another.
	sys       context.Context
	deadline  time.Time
	renewedAt time.Time
	attempted int
	stopped   bool
}

// allow reports whether one more hour may be dispatched. The first hour of a
// tick is always allowed, whatever the budget says, so that progress is
// guaranteed even with an absurdly small MaxTickDuration.
func (g *tickGate) allow(ctx context.Context) bool {
	if g.stopped {
		return false
	}
	if g.attempted > 0 {
		if time.Now().After(g.deadline) {
			g.stop("tick budget " + g.w.opts.MaxTickDuration.String() + " spent")
			return false
		}
		// Renew at half the TTL rather than every hour: one small write per
		// several hours, and the lease never gets within half a TTL of expiry.
		if time.Since(g.renewedAt) > g.w.opts.LeaseTTL/2 {
			if !g.w.renewLease(g.leaseCtx(ctx)) {
				g.stop("lease lost or not renewable")
				return false
			}
			g.renewedAt = time.Now()
		}
	}
	g.attempted++
	return true
}

func (g *tickGate) stop(reason string) {
	g.stopped = true
	log.Printf("archive: stopping this tick after %d hours: %s; the rest drains next tick", g.attempted, reason)
}

// leaseCtx is the context the lease is renewed on: the tick's unscoped one,
// falling back to the caller's when a test drives the gate directly. The lease
// row is instance-wide and carries no org.
func (g *tickGate) leaseCtx(ctx context.Context) context.Context {
	if g.sys != nil {
		return g.sys
	}
	return ctx
}

// renewLease re-acquires the instance-wide tiering lease mid-tick, on the
// unscoped context Tick already established: the lease is per instance, not
// per tenant.
func (w *Worker) renewLease(ctx context.Context) bool {
	if w.deps.Lease == nil {
		return true
	}
	ok, err := w.deps.Lease.AcquireLease(ctx, "tiering", w.opts.Holder, w.opts.LeaseTTL, time.Now().UTC())
	if err != nil {
		slog.Error("archive: lease renew failed", "err", err)
		return false
	}
	return ok
}

// tickOrg processes one org. It resolves every project's destination first,
// then, for every resolved destination, walks each (project, category) stream
// forward from its manifest cursor with one index seek per hour, capped by
// HoursPerTick, so a project with a large backlog cannot exhaust another's
// share and the cost never depends on how many rows the hot store holds.
func (w *Worker) tickOrg(ctx context.Context, orgID domain.OrgID, now time.Time, gate *tickGate) (uploaded, failed int) {
	// Entitlement is checked here, once per org per tick, not per project: an
	// unentitled org must not have its rows read, let alone uploaded, and the
	// settings page refusing to render is not the enforcement point. A
	// lookup error skips the org for this tick too — logged here, since the
	// worker is the only one of the three callers of Entitled where an error
	// is safe to treat the same as "not entitled" (see WorkerDeps.Entitled).
	if w.deps.Entitled != nil {
		ok, err := w.deps.Entitled(orgID)
		if err != nil {
			slog.Warn("archive: entitlement lookup failed, org skipped this tick", "org", orgID, "err", err)
			return 0, 0
		}
		if !ok {
			log.Printf("archive: org %s: plan does not include the archive, skipping", orgID)
			return 0, 0
		}
	}
	projects, err := w.deps.Projects.ListProjectIDs(ctx, orgID)
	if err != nil {
		slog.Error("archive: list projects failed", "org", orgID, "err", err)
		return 0, 0
	}

	order := make([]domain.ProjectID, 0, len(projects))
	dests := make(map[domain.ProjectID]*domain.ArchiveDest, len(projects))
	for _, pid := range projects {
		dest, err := w.deps.Resolver.Resolve(ctx, orgID, pid)
		if err != nil {
			slog.Warn("archive: resolve destination failed, project skipped", "org", orgID, "project", pid, "err", err)
			continue
		}
		if dest == nil {
			continue
		}
		order = append(order, pid)
		dests[pid] = dest
	}
	if len(dests) == 0 {
		return 0, 0
	}

	// Health is accumulated per destination, not per project. Two projects can
	// resolve to the same row (or the same environment), and recording health
	// inside the per-project pass made it last-writer-wins: a healthy project
	// reset consecutive_failures on a destination the next project was still
	// failing against, so the banner and the stalled alert never fired.
	runs := map[destKey]*destRun{}
	var runOrder []destKey
	for _, pid := range order {
		dest := dests[pid]
		k := destHealthKey(dest)
		run, ok := runs[k]
		if !ok {
			run = &destRun{dest: dest, days: map[time.Time]bool{}}
			runs[k] = run
			runOrder = append(runOrder, k)
		}
		run.projects = append(run.projects, pid)
		for _, cat := range logCategories {
			if dest.ArchivesCategory(cat) {
				w.walkStream(ctx, run, orgID, pid, cat, now, gate)
			}
		}
	}
	w.writeManifestDays(ctx, runOrder, runs)
	for _, k := range runOrder {
		run := runs[k]
		uploaded += run.uploaded
		failed += run.failed
		switch {
		case run.lastErr != nil:
			w.health(ctx, run.dest, now, run.lastErr)
		case run.uploaded > 0:
			w.health(ctx, run.dest, now, nil)
		}
	}
	return uploaded, failed
}

// destKey identifies the destination a tick's work is attributed to. Row
// destinations are keyed by the row they would write health to — the org row
// for an org-level destination, the project row for a project one — and the
// environment destination by its org, which is where its in-memory health
// lives.
type destKey struct {
	source    string
	orgID     domain.OrgID
	projectID domain.ProjectID
}

func destHealthKey(d *domain.ArchiveDest) destKey {
	switch d.Source {
	case "env", "org":
		return destKey{source: d.Source, orgID: d.OrgID}
	default:
		return destKey{source: d.Source, orgID: d.OrgID, projectID: d.ProjectID}
	}
}

// destRun is one tick's work against one destination, across every project
// that resolves to it.
type destRun struct {
	dest     *domain.ArchiveDest
	bucket   domain.ObjectStore
	projects []domain.ProjectID
	// days are the UTC days this run uploaded into; their bucket manifests are
	// rewritten from the database once the hours are done.
	days map[time.Time]bool
	// uploaded and failed count hours; lastErr is the cause health records.
	uploaded int
	failed   int
	lastErr  error
}

// manifestTarget is one day-manifest object and everything that writes into it.
// The key is (bucket, prefix) because domain.ManifestKey is: two destinations
// aimed at the same bucket and prefix share the org's manifest object, so it has
// to be written from the union of their projects or each rewrite would drop the
// other's lines.
type manifestTarget struct {
	dest *domain.ArchiveDest
	// projects is every project of the org whose destination lands in this
	// object, whether or not it uploaded this tick. The object is rewritten
	// whole, so a project left out of this list is a project whose lines
	// disappear from the current version.
	projects []domain.ProjectID
	// writers are the destinations that uploaded into the object this tick:
	// they decide which days are rewritten, they provide the bucket, and they
	// are the ones a failed write is recorded against.
	writers []*destRun
	days    map[time.Time]bool
}

// writeManifestDays rewrites the bucket manifest of every day this tick touched,
// from the database rows, after the hours are uploaded. Rewriting rather than
// appending is what makes a failed manifest write recoverable: the next tick
// that touches the day writes every line the table holds, including the one that
// was lost. A failure is recorded against the health of every destination
// writing into that object so it is visible, but it never fails the hours — the
// rows are already in the table, which is the authoritative copy.
func (w *Worker) writeManifestDays(ctx context.Context, runOrder []destKey, runs map[destKey]*destRun) {
	type manKey struct{ bucket, prefix string }
	targets := map[manKey]*manifestTarget{}
	var order []manKey
	// Every run contributes its projects, including a co-located destination
	// that uploaded nothing this tick: the object is rewritten whole, so
	// listing only the uploading destination's projects would PUT a version
	// with the other's lines missing. Only runs that uploaded contribute days.
	for _, k := range runOrder {
		run := runs[k]
		mk := manKey{run.dest.Bucket, run.dest.Prefix}
		t, ok := targets[mk]
		if !ok {
			t = &manifestTarget{dest: run.dest, days: map[time.Time]bool{}}
			targets[mk] = t
			order = append(order, mk)
		}
		t.projects = append(t.projects, run.projects...)
		if len(run.days) == 0 {
			continue
		}
		t.writers = append(t.writers, run)
		for day := range run.days {
			t.days[day] = true
		}
	}
	for _, mk := range order {
		t := targets[mk]
		for day := range t.days {
			w.writeManifestDay(ctx, t, day)
		}
	}
}

func (w *Worker) writeManifestDay(ctx context.Context, t *manifestTarget, day time.Time) {
	orgID := t.dest.OrgID
	fail := func(err error) {
		wrapped := fmt.Errorf("manifest %s: %w", day.Format("2006-01-02"), err)
		slog.Warn("archive: manifest write failed, retried next tick", "org", orgID, "day", day.Format("2006-01-02"), "err", err)
		// Health only: the hour is archived and verifiable from the table
		// either way, so a manifest failure must not fail it. Recorded against
		// the destinations that wrote into this object, not against a
		// co-located one that was idle this tick.
		for _, run := range t.writers {
			if run.lastErr == nil {
				run.lastErr = wrapped
			}
		}
	}
	var objs []domain.ArchiveObject
	for _, pid := range t.projects {
		list, err := w.deps.Manifest.ListArchiveObjects(ctx, domain.ArchiveQuery{
			OrgID: orgID, ProjectID: pid, Since: day, Until: day.Add(24 * time.Hour)})
		if err != nil {
			fail(err)
			return
		}
		objs = append(objs, list...)
	}
	// A target only reaches here with at least one writer, which is also the
	// only run guaranteed to have opened its bucket successfully this tick.
	bucket, err := w.bucketFor(t.writers[0])
	if err != nil {
		fail(err)
		return
	}
	if err := WriteManifestDay(ctx, bucket, t.dest.Prefix, orgID, day, objs); err != nil {
		fail(err)
	}
}

// bucketFor opens the destination's bucket once per tick and reuses it across
// every project sharing that destination.
func (w *Worker) bucketFor(run *destRun) (domain.ObjectStore, error) {
	if run.bucket != nil {
		return run.bucket, nil
	}
	b, err := w.deps.OpenBucket(*run.dest)
	if err != nil {
		return nil, err
	}
	run.bucket = b
	return b, nil
}

// walkStream archives one (project, category) stream forward from its
// manifest cursor: seek the first row at or after the cursor, archive that
// hour if it is sealed, move the cursor past it, repeat. Any failure — the
// cursor read, the seek, the bucket, the hour — is recorded on the run and
// stops this stream for the tick, so hours stay contiguous: archiving a later
// hour past a failed one would move the cursor over it for good.
func (w *Worker) walkStream(ctx context.Context, run *destRun, orgID domain.OrgID, pid domain.ProjectID, cat string, now time.Time, gate *tickGate) {
	fail := func(err error) {
		slog.Warn("archive: stream failed, retried next tick", "org", orgID, "project", pid, "category", cat, "err", err)
		run.failed++
		run.lastErr = err
	}
	var cursor time.Time
	last, err := w.deps.Manifest.LastArchiveObject(ctx, orgID, pid, cat)
	if err != nil {
		fail(fmt.Errorf("cursor: %w", err))
		return
	}
	if last != nil {
		cursor = last.End()
	}
	for n := 0; n < w.opts.HoursPerTick; n++ {
		ts, found, err := w.deps.Source.NextLogAt(ctx, orgID, pid, cat, cursor)
		if err != nil {
			fail(fmt.Errorf("seek: %w", err))
			return
		}
		if !found {
			return
		}
		hour, sealed := SealedHour(ts, now, w.opts.SealLag)
		if !sealed || !gate.allow(ctx) {
			return
		}
		bucket, err := w.bucketFor(run)
		if err != nil {
			fail(fmt.Errorf("open bucket: %w", err))
			return
		}
		p := domain.HourPartition{OrgID: orgID, ProjectID: pid, Category: cat,
			Day: hour.Truncate(24 * time.Hour), Hour: hour.Hour()}
		if err := w.archiveHour(ctx, run.dest, bucket, p, now); err != nil {
			fail(fmt.Errorf("%s: %w", p.ObjectKey(run.dest.Prefix), err))
			return
		}
		run.uploaded++
		run.days[p.Day.UTC()] = true
		cursor = hour.Add(time.Hour)
	}
}

// health records on the row the destination came from; env destinations
// have no row, so their health goes to deps.EnvHealth instead.
func (w *Worker) health(ctx context.Context, dest *domain.ArchiveDest, now time.Time, cause error) {
	if dest.Source == "env" {
		if w.deps.EnvHealth != nil {
			w.deps.EnvHealth.Record(dest.OrgID, now, cause)
		}
		return
	}
	if w.deps.Dests == nil {
		return
	}
	pid := dest.ProjectID
	if dest.Source == "org" {
		pid = ""
	}
	if err := w.deps.Dests.RecordArchiveHealth(ctx, dest.OrgID, pid, now, cause); err != nil {
		slog.Error("archive: record health failed", "org", dest.OrgID, "project", pid, "err", err)
	}
}

// writeObject is a seam over WriteJSONL so a test can inject a writer that
// fails without draining next, to exercise the producer shutdown path below.
var writeObject = WriteJSONL

// archiveHour writes one hour to a temp file, uploads it, and records it.
// The database cursor is closed before the upload starts.
func (w *Worker) archiveHour(ctx context.Context, dest *domain.ArchiveDest, bucket domain.ObjectStore, p domain.HourPartition, now time.Time) error {
	tmp, err := os.CreateTemp(w.opts.TempDir, "kissops-archive-*.jsonl.gz")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	h := sha256.New()
	out := io.MultiWriter(tmp, h)

	// pctx is the producer's own context: on the first write error, writeObject
	// stops calling next and never drains rowCh again, so the producer must be
	// released explicitly or it blocks forever on a full, unread channel.
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rowCh := make(chan domain.LogEvent, 1024)
	errCh := make(chan error, 1)
	go func() {
		errCh <- w.deps.Source.StreamLogsForHour(pctx, p, func(e domain.LogEvent) error {
			select {
			case rowCh <- e:
				return nil
			case <-pctx.Done():
				return pctx.Err()
			}
		})
		close(rowCh)
	}()
	res, werr := writeObject(out, func() (domain.LogEvent, bool, error) {
		e, ok := <-rowCh
		return e, ok, nil
	})
	// Whatever writeObject did, free the producer: cancel so a blocked send
	// returns, then drain until it closes rowCh on its way out. Only then is
	// it safe to read errCh without risking a permanent block.
	cancel()
	for range rowCh {
	}
	serr := <-errCh
	if werr != nil {
		return fmt.Errorf("write: %w", werr)
	}
	if serr != nil {
		return fmt.Errorf("stream: %w", serr)
	}
	if res.Rows == 0 {
		return nil // enumeration said rows exist; a race with prune is harmless
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	key := p.ObjectKey(dest.Prefix)

	// The chain tail is read before the upload, and a failed read fails the
	// hour. Swallowing the error persisted an empty prev_sha256, which the
	// chain verifier reports as a permanent break at that hour — a transient
	// "database is locked" turned into a forever-broken audit chain. Failing
	// first means nothing is uploaded and the next tick retries the hour.
	last, err := w.deps.Manifest.LastArchiveObject(ctx, p.OrgID, p.ProjectID, p.Category)
	if err != nil {
		return fmt.Errorf("chain tail: %w", err)
	}
	prev := ""
	if last != nil {
		prev = last.SHA256
	}

	if err := bucket.Put(ctx, key, tmp, size, sum, "application/gzip"); err != nil {
		return fmt.Errorf("put: %w", err)
	}
	obj := domain.ArchiveObject{
		HourPartition: p, Bucket: dest.Bucket, ObjectKey: key, Format: Format,
		RowCount: res.Rows, SizeBytes: size, SHA256: sum, PrevSHA256: prev,
		MinTS: res.MinTS, MaxTS: res.MaxTS, WrittenAt: now,
	}
	// The bucket copy of the manifest is written per day by writeManifestDays
	// once the tick's hours are done, from the table rows — not appended here,
	// because a failed append lost its line for good.
	if err := w.deps.Manifest.RecordArchiveObject(ctx, &obj); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return nil
}
