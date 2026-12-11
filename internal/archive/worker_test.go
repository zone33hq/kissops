// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// memSource is an in-memory LogArchiveSource plus ArchiveManifest so the
// worker can be driven without a database.
type memSource struct {
	mu       sync.Mutex
	rows     map[string][]domain.LogEvent // key: partition key
	recorded map[string]domain.ArchiveObject
	seeks    int   // NextLogAt calls, for the volume-independence test
	seekErr  error // when set, NextLogAt fails
}

func pkey(p domain.HourPartition) string {
	return string(p.OrgID) + "/" + string(p.ProjectID) + "/" + p.Category + "/" + p.DayString() + "/" + itoa2(p.Hour)
}
func itoa2(n int) string { return string(rune('0'+n/10)) + string(rune('0'+n%10)) }

func newMemSource() *memSource {
	return &memSource{rows: map[string][]domain.LogEvent{}, recorded: map[string]domain.ArchiveObject{}}
}

func (m *memSource) add(p domain.HourPartition, n int) {
	for i := 0; i < n; i++ {
		m.rows[pkey(p)] = append(m.rows[pkey(p)], domain.LogEvent{OrgID: p.OrgID, ProjectID: p.ProjectID, Category: p.Category,
			Timestamp: p.Start().Add(time.Duration(i) * time.Minute), Level: "info", Raw: []byte("row")})
	}
}

func (m *memSource) StreamLogsForHour(_ context.Context, p domain.HourPartition, fn func(domain.LogEvent) error) error {
	m.mu.Lock()
	rows := append([]domain.LogEvent(nil), m.rows[pkey(p)]...)
	m.mu.Unlock()
	for _, e := range rows {
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

// NextLogAt mirrors the store: the earliest row of the stream at or after at.
func (m *memSource) NextLogAt(_ context.Context, orgID domain.OrgID, pid domain.ProjectID, cat string, at time.Time) (time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seeks++
	if m.seekErr != nil {
		return time.Time{}, false, m.seekErr
	}
	var best time.Time
	found := false
	for _, rows := range m.rows {
		for _, e := range rows {
			if e.OrgID != orgID || e.ProjectID != pid || e.Category != cat || e.Timestamp.Before(at) {
				continue
			}
			if !found || e.Timestamp.Before(best) {
				best, found = e.Timestamp, true
			}
		}
	}
	return best, found, nil
}
func (m *memSource) RecordArchiveObject(_ context.Context, o *domain.ArchiveObject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recorded[pkey(o.HourPartition)] = *o
	return nil
}

// ListArchiveObjects mirrors the store: objects of one (org, project) whose
// hour overlaps [Since, Until), newest hour first. The worker reads it back to
// rewrite a day's bucket manifest.
func (m *memSource) ListArchiveObjects(_ context.Context, q domain.ArchiveQuery) ([]domain.ArchiveObject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []domain.ArchiveObject
	for _, o := range m.recorded {
		if o.OrgID != q.OrgID || o.ProjectID != q.ProjectID {
			continue
		}
		if q.Category != "" && o.Category != q.Category {
			continue
		}
		if !q.Since.IsZero() && !o.End().After(q.Since) {
			continue
		}
		if !q.Until.IsZero() && !o.Start().Before(q.Until) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start().After(out[j].Start()) })
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}
func (m *memSource) LastArchiveObject(_ context.Context, orgID domain.OrgID, pid domain.ProjectID, cat string) (*domain.ArchiveObject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var last *domain.ArchiveObject
	for _, o := range m.recorded {
		o := o
		if o.OrgID == orgID && o.ProjectID == pid && o.Category == cat && (last == nil || o.Start().After(last.Start())) {
			last = &o
		}
	}
	return last, nil
}
func (m *memSource) ArchiveStats(context.Context, domain.OrgID) ([]domain.ArchiveProjectStats, error) {
	return nil, nil
}
func (m *memSource) CountArchiveObjects(context.Context, domain.OrgID) (int64, error) { return 0, nil }

type memLease struct{ held bool }

func (l *memLease) AcquireLease(context.Context, string, string, time.Duration, time.Time) (bool, error) {
	return !l.held, nil
}

type memOrgs struct{ ids []domain.OrgID }

func (o memOrgs) ListOrgIDs(context.Context) ([]domain.OrgID, error) { return o.ids, nil }

type memProjects struct {
	byOrg map[domain.OrgID][]domain.ProjectID
}

func (p memProjects) ListProjectIDs(_ context.Context, org domain.OrgID) ([]domain.ProjectID, error) {
	return p.byOrg[org], nil
}

func testWorker(t *testing.T, src *memSource, store *memStore, dests *memDestStore) *Worker {
	t.Helper()
	env := DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s", "KISSOPS_ARCHIVE_PREFIX": "acme"})
	sealer, _ := NewSealer("0123456789abcdef0123456789abcdef")
	return NewWorker(WorkerDeps{
		Orgs:     memOrgs{ids: []domain.OrgID{"o1"}},
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Source:   src, Manifest: src, Dests: dests, Lease: &memLease{},
		Resolver:   NewResolver(dests, env, sealer),
		OpenBucket: func(domain.ArchiveDest) (domain.ObjectStore, error) { return store, nil },
	}, WorkerOptions{SealLag: time.Hour, HoursPerTick: 48, LeaseTTL: time.Minute, Holder: "test", TempDir: t.TempDir()})
}

func TestWorker_ArchivesSealedHoursInOrderWithChain(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p9 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	p10 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 10}
	p12 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 12} // not sealed at 13:30
	src.add(p9, 3)
	src.add(p10, 2)
	src.add(p12, 1)

	w := testWorker(t, src, store, &memDestStore{})
	rep := w.Tick(context.Background(), day.Add(13*time.Hour+30*time.Minute))
	if rep.Uploaded != 2 || rep.Failed != 0 {
		t.Fatalf("report: %+v", rep)
	}
	o9 := src.recorded[pkey(p9)]
	o10 := src.recorded[pkey(p10)]
	if o9.RowCount != 3 || o9.PrevSHA256 != "" || o9.Format != Format || o9.ObjectKey != p9.ObjectKey("acme") {
		t.Fatalf("o9: %+v", o9)
	}
	if o10.PrevSHA256 != o9.SHA256 {
		t.Fatalf("chain: o10.prev=%s o9.sha=%s", o10.PrevSHA256, o9.SHA256)
	}
	if _, ok := store.objects[o10.ObjectKey]; !ok {
		t.Fatal("object not uploaded")
	}
	// The day's bucket manifest is rewritten from the table once the hours are
	// done: one line per object of that day, both hours present.
	man, ok := store.objects[domain.ManifestKey("acme", "o1", day)]
	if !ok {
		t.Fatal("day manifest not written")
	}
	if lines := bytes.Count(man, []byte("\n")); lines != 2 {
		t.Fatalf("manifest lines = %d, want 2:\n%s", lines, man)
	}
	for _, sum := range []string{o9.SHA256, o10.SHA256} {
		if !bytes.Contains(man, []byte(sum)) {
			t.Fatalf("manifest is missing %s:\n%s", sum, man)
		}
	}
	if got := VerifyObject(context.Background(), store, o10); !got.OK {
		t.Fatalf("uploaded bytes do not match recorded hash: %+v", got)
	}
	// Second tick: nothing left.
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour+30*time.Minute)); rep.Uploaded != 0 {
		t.Fatalf("second tick: %+v", rep)
	}
}

func TestWorker_PutFailureRecordsHealthAndRetries(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	dests := &memDestStore{}
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	src.add(p, 1)
	store.failPut = errors.New("bucket down")

	w := testWorker(t, src, store, dests)
	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 0 || rep.Failed != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if _, done := src.recorded[pkey(p)]; done {
		t.Fatal("manifest must not record a failed upload")
	}
	store.failPut = nil
	rep = w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 1 {
		t.Fatalf("retry: %+v", rep)
	}
}

// TestWorker_UnentitledOrgUploadsNothing: the plan gate has to hold in the
// worker too. A settings page that refuses to render is not enforcement —
// the tiering worker never sees a request and would otherwise archive a
// starter org's logs to the managed bucket anyway.
func TestWorker_UnentitledOrgUploadsNothing(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	src.add(p, 3)

	w := testWorker(t, src, store, &memDestStore{})
	w.deps.Entitled = func(domain.OrgID) (bool, error) { return false, nil }

	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 0 || rep.Failed != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if len(store.objects) != 0 {
		t.Fatalf("unentitled org uploaded %d objects", len(store.objects))
	}
	if _, done := src.recorded[pkey(p)]; done {
		t.Fatal("unentitled org recorded a manifest row")
	}
	// Entitled again (an upgrade): the hour is still there and goes up.
	w.deps.Entitled = func(domain.OrgID) (bool, error) { return true, nil }
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 1 {
		t.Fatalf("after upgrade: %+v", rep)
	}
}

// TestWorker_EntitlementLookupErrorSkipsOrg: the worker is the one place
// where an entitlement lookup error is safe to treat like "not entitled" —
// skipping means nothing is read or uploaded either way, and the next tick
// tries again. Unlike the guard and the health view, there is no
// fail-closed/fail-open distinction to get wrong here.
func TestWorker_EntitlementLookupErrorSkipsOrg(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	src.add(p, 3)

	w := testWorker(t, src, store, &memDestStore{})
	w.deps.Entitled = func(domain.OrgID) (bool, error) { return false, errors.New("org lookup: db unavailable") }

	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 0 || rep.Failed != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if len(store.objects) != 0 {
		t.Fatalf("org uploaded %d objects despite an entitlement lookup error", len(store.objects))
	}
	if _, done := src.recorded[pkey(p)]; done {
		t.Fatal("org recorded a manifest row despite an entitlement lookup error")
	}
}

// failingTail is a manifest whose chain-tail lookup fails a fixed number of
// times, standing in for "database is locked" on the one SQLite connection.
type failingTail struct {
	*memSource
	fails int
}

func (f *failingTail) LastArchiveObject(ctx context.Context, orgID domain.OrgID, pid domain.ProjectID, cat string) (*domain.ArchiveObject, error) {
	if f.fails > 0 {
		f.fails--
		return nil, errors.New("database is locked")
	}
	return f.memSource.LastArchiveObject(ctx, orgID, pid, cat)
}

// TestWorker_ChainTailErrorFailsTheHourWithoutUploading: a transient failure
// reading the chain tail used to be swallowed, persisting an empty
// prev_sha256 that the verifier reports as a permanent break. The hour must
// fail whole — nothing uploaded, nothing recorded — and succeed on retry.
func TestWorker_ChainTailErrorFailsTheHourWithoutUploading(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p9 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	src.add(p9, 2)

	w := testWorker(t, src, store, &memDestStore{})
	w.deps.Manifest = &failingTail{memSource: src, fails: 1}

	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 0 || rep.Failed != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if len(store.objects) != 0 {
		t.Fatalf("a failed chain-tail lookup uploaded %d objects", len(store.objects))
	}
	if _, done := src.recorded[pkey(p9)]; done {
		t.Fatal("manifest row recorded despite the chain-tail failure")
	}
	// Next tick: the lookup works, the hour goes up with a real chain link.
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 1 || rep.Failed != 0 {
		t.Fatalf("retry: %+v", rep)
	}
	if _, ok := store.objects[p9.ObjectKey("acme")]; !ok {
		t.Fatal("object not uploaded on the retry")
	}
}

// TestWorker_SharedDestinationHealthIsPerDestination: two projects archive to
// the same env destination and the first one fails. Health used to be written
// per project, so the second project's success reset consecutive_failures on a
// destination that was still broken — the banner and the stalled alert could
// never fire. The destination must end the tick recording the failure.
func TestWorker_SharedDestinationHealthIsPerDestination(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	store.failPutMatch = "project_id=p1" // p1 fails, p2 (listed after) succeeds
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}, 1)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p2", Category: "audit", Day: day, Hour: 9}, 1)

	envHealth := NewEnvHealth()
	w := testWorker(t, src, store, &memDestStore{})
	w.deps.Projects = memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1", "p2"}}}
	w.deps.EnvHealth = envHealth

	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 1 || rep.Failed != 1 {
		t.Fatalf("report: %+v", rep)
	}
	h := envHealth.Get("o1")
	if h.ConsecutiveFailures != 1 {
		t.Fatalf("consecutive failures = %d, want 1: a healthy project must not clear a failing destination (%+v)", h.ConsecutiveFailures, h)
	}
	if h.LastSuccessAt != nil {
		t.Fatalf("last success stamped on a failing destination: %+v", h)
	}
	if h.LastError == "" {
		t.Fatalf("no error recorded: %+v", h)
	}
	// With the failure cleared, the same destination records success once.
	store.failPutMatch = ""
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 1 || rep.Failed != 0 {
		t.Fatalf("second tick: %+v", rep)
	}
	if h := envHealth.Get("o1"); h.ConsecutiveFailures != 0 || h.LastSuccessAt == nil {
		t.Fatalf("recovery not recorded: %+v", h)
	}
}

// TestWorker_TickBudgetStopsDispatchingHours: a tick must not hold SQLite's
// only connection through dozens of streaming hour queries. Past
// MaxTickDuration the tick stops dispatching, and the backlog drains on the
// following ticks — but the first hour always goes, so a tiny budget slows the
// drain instead of stopping it.
func TestWorker_TickBudgetStopsDispatchingHours(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	for _, hour := range []int{9, 10, 11} {
		src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: hour}, 1)
	}
	w := testWorker(t, src, store, &memDestStore{})
	w.opts.MaxTickDuration = time.Nanosecond // spent by the time hour 9 is done

	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 1 || rep.Failed != 0 {
		t.Fatalf("first tick: %+v, want one hour attempted", rep)
	}
	if got := len(src.recorded); got != 1 {
		t.Fatalf("recorded %d hours, want 1", got)
	}
	if _, ok := src.recorded[pkey(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9})]; !ok {
		t.Fatal("the oldest hour is the one that must go first")
	}
	// The backlog is not lost: each further tick takes the next hour.
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 1 {
		t.Fatalf("second tick: %+v", rep)
	}
	w.opts.MaxTickDuration = time.Minute
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 1 {
		t.Fatalf("third tick: %+v", rep)
	}
	if got := len(src.recorded); got != 3 {
		t.Fatalf("recorded %d hours, want all 3 drained", got)
	}
}

// TestWorker_RenewsLeaseBetweenHours: a tick longer than the lease TTL would
// otherwise let a second instance start its own tiering run underneath it.
func TestWorker_RenewsLeaseBetweenHours(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	for _, hour := range []int{9, 10, 11} {
		src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: hour}, 1)
	}
	lease := &countingLease{}
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	w.deps.Lease = lease
	w.opts.LeaseTTL = 0 // renew before every hour after the first

	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 3 {
		t.Fatalf("report: %+v", rep)
	}
	if lease.acquires < 3 {
		t.Fatalf("lease acquired %d times for 3 hours: it is not being renewed mid-tick", lease.acquires)
	}
	// A lost lease stops the tick rather than working under another holder.
	lease.acquires, lease.lostAfter = 0, 1
	src2 := newMemSource()
	for _, hour := range []int{9, 10, 11} {
		src2.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: hour}, 1)
	}
	w2 := testWorker(t, src2, newMemStore(), &memDestStore{})
	w2.deps.Lease = lease
	w2.opts.LeaseTTL = 0
	if rep := w2.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 1 {
		t.Fatalf("a lost lease must stop the tick after the hour in flight: %+v", rep)
	}
}

// countingLease grants the lease, counting acquisitions, and can start
// refusing after a given number of them to model another instance taking over.
type countingLease struct {
	acquires  int
	lostAfter int // 0 = never lost
}

func (l *countingLease) AcquireLease(context.Context, string, string, time.Duration, time.Time) (bool, error) {
	l.acquires++
	if l.lostAfter > 0 && l.acquires > l.lostAfter {
		return false, nil
	}
	return true, nil
}

// TestWorker_TwoDestinationsSharingAPrefixWriteOneManifest: the day manifest is
// keyed by (bucket, prefix, org), so an agency that points a project row at the
// same bucket as the org default shares one manifest object. Each destination
// rewriting it from only its own projects would drop the other's lines, which is
// the same data loss the append rewrite exists to prevent.
func TestWorker_TwoDestinationsSharingAPrefixWriteOneManifest(t *testing.T) {
	ctx := context.Background()
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}, 1)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p2", Category: "audit", Day: day, Hour: 9}, 1)

	enc, err := mustSealer().Seal("s")
	if err != nil {
		t.Fatal(err)
	}
	row := func(pid domain.ProjectID) *domain.ArchiveDest {
		return &domain.ArchiveDest{OrgID: "o1", ProjectID: pid, Provider: "other", Endpoint: "https://x",
			Bucket: "b", Prefix: "acme", AccessKey: "a", SecretKeyEnc: enc, Enabled: true}
	}
	dests := &memDestStore{}
	_ = dests.UpsertArchiveDest(ctx, row(""))   // org default
	_ = dests.UpsertArchiveDest(ctx, row("p2")) // project row, same bucket and prefix
	w := testWorker(t, src, store, dests)
	w.deps.Projects = memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1", "p2"}}}

	if rep := w.Tick(ctx, day.Add(13*time.Hour)); rep.Uploaded != 2 || rep.Failed != 0 {
		t.Fatalf("report: %+v", rep)
	}
	man := store.objects[domain.ManifestKey("acme", "o1", day)]
	if lines := bytes.Count(man, []byte("\n")); lines != 2 {
		t.Fatalf("manifest lines = %d, want 2 (one per project):\n%s", lines, man)
	}
	for _, pid := range []string{`"project_id":"p1"`, `"project_id":"p2"`} {
		if !bytes.Contains(man, []byte(pid)) {
			t.Fatalf("manifest is missing %s:\n%s", pid, man)
		}
	}
}

// TestWorker_ManifestKeepsCoLocatedDestinationLines is the second half of the
// shared-manifest problem: a later tick in which only one of the two co-located
// destinations has anything to upload must still rewrite the day object from
// every project that lands in it. Building the project list from the uploading
// destinations alone PUTs a version with the idle destination's lines deleted —
// a silent loss of exactly the recovery copy the manifest exists to be.
func TestWorker_ManifestKeepsCoLocatedDestinationLines(t *testing.T) {
	ctx := context.Background()
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	hour := func(pid domain.ProjectID, h int) domain.HourPartition {
		return domain.HourPartition{OrgID: "o1", ProjectID: pid, Category: "audit", Day: day, Hour: h}
	}
	src.add(hour("p1", 9), 1)
	src.add(hour("p2", 9), 1)

	enc, err := mustSealer().Seal("s")
	if err != nil {
		t.Fatal(err)
	}
	row := func(pid domain.ProjectID) *domain.ArchiveDest {
		return &domain.ArchiveDest{OrgID: "o1", ProjectID: pid, Provider: "other", Endpoint: "https://x",
			Bucket: "b", Prefix: "acme", AccessKey: "a", SecretKeyEnc: enc, Enabled: true}
	}
	dests := &memDestStore{}
	_ = dests.UpsertArchiveDest(ctx, row(""))   // org default, serves p1
	_ = dests.UpsertArchiveDest(ctx, row("p2")) // project row, same bucket and prefix
	w := testWorker(t, src, store, dests)
	w.deps.Projects = memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1", "p2"}}}

	manKey := domain.ManifestKey("acme", "o1", day)
	if rep := w.Tick(ctx, day.Add(13*time.Hour)); rep.Uploaded != 2 || rep.Failed != 0 {
		t.Fatalf("first tick: %+v", rep)
	}
	if lines := bytes.Count(store.objects[manKey], []byte("\n")); lines != 2 {
		t.Fatalf("after the first tick: %d lines, want 2:\n%s", lines, store.objects[manKey])
	}

	// Second tick: only p1, on the org row, has a new sealed hour. p2's
	// destination uploads nothing, and its line must survive the rewrite.
	src.add(hour("p1", 10), 1)
	if rep := w.Tick(ctx, day.Add(14*time.Hour)); rep.Uploaded != 1 || rep.Failed != 0 {
		t.Fatalf("second tick: %+v", rep)
	}
	man := store.objects[manKey]
	if lines := bytes.Count(man, []byte("\n")); lines != 3 {
		t.Fatalf("after the second tick: %d lines, want 3:\n%s", lines, man)
	}
	if !bytes.Contains(man, []byte(`"project_id":"p2"`)) {
		t.Fatalf("the idle destination's line was dropped by the rewrite:\n%s", man)
	}
	for _, h := range []string{`"hour":9`, `"hour":10`} {
		if !bytes.Contains(man, []byte(h)) {
			t.Fatalf("manifest is missing %s:\n%s", h, man)
		}
	}
}

func TestWorker_SkipsWhenLeaseHeldElsewhere(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}, 1)
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	w.deps.Lease = &memLease{held: true}
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 0 || !rep.Skipped {
		t.Fatalf("lease: %+v", rep)
	}
}

func TestWorker_NoDestinationNoWork(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}, 1)
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	w.deps.Resolver = NewResolver(&memDestStore{}, nil, nil)
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 0 || rep.Failed != 0 {
		t.Fatalf("no dest: %+v", rep)
	}
}

// TestWorker_WriterFailureDoesNotDeadlock guards the producer/consumer
// shutdown path in archiveHour: writeObject failing early must not leave the
// StreamLogsForHour goroutine blocked forever on a full, unread rowCh.
func TestWorker_WriterFailureDoesNotDeadlock(t *testing.T) {
	orig := writeObject
	writeObject = func(io.Writer, func() (domain.LogEvent, bool, error)) (WriteResult, error) {
		return WriteResult{}, errors.New("disk full")
	}
	t.Cleanup(func() { writeObject = orig })

	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	src.add(p, 5000)

	w := testWorker(t, src, newMemStore(), &memDestStore{})

	doneCh := make(chan TickReport, 1)
	go func() { doneCh <- w.Tick(context.Background(), day.Add(13*time.Hour)) }()

	select {
	case rep := <-doneCh:
		if rep.Failed != 1 {
			t.Fatalf("report: %+v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Tick did not return: producer deadlocked against an undrained rowCh")
	}
	if _, recorded := src.recorded[pkey(p)]; recorded {
		t.Fatal("manifest must not record a failed write")
	}
}

// TestWorker_SeekErrorRecordsDestinationFailure (spec D4): a failed seek used
// to return before health was recorded, so the failure counter never moved
// and the stalled alert could not fire.
func TestWorker_SeekErrorRecordsDestinationFailure(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}, 1)
	src.seekErr = errors.New("statement timeout")
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	env := NewEnvHealth()
	w.deps.EnvHealth = env
	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Failed == 0 {
		t.Fatalf("a seek error must count as a failure: %+v", rep)
	}
	if h := env.Get("o1"); h.ConsecutiveFailures != 1 || !strings.Contains(h.LastError, "statement timeout") {
		t.Fatalf("health not recorded: %+v", h)
	}
}

// TestWorker_FailureStopsTheStream: hours stay contiguous. After hour 9 fails,
// hour 10 must not be archived this tick — the cursor is the newest manifest
// row, so archiving 10 would silently skip 9 forever.
func TestWorker_FailureStopsTheStream(t *testing.T) {
	src := newMemSource()
	store := newMemStore()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	p9 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 9}
	p10 := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 10}
	src.add(p9, 1)
	src.add(p10, 1)
	store.failPutMatch = "hh=09"
	w := testWorker(t, src, store, &memDestStore{})
	rep := w.Tick(context.Background(), day.Add(13*time.Hour))
	if rep.Uploaded != 0 || rep.Failed != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if _, done := src.recorded[pkey(p10)]; done {
		t.Fatal("hour 10 archived past a failed hour 9")
	}
	store.failPutMatch = ""
	if rep := w.Tick(context.Background(), day.Add(13*time.Hour)); rep.Uploaded != 2 {
		t.Fatalf("recovery drains both hours in order: %+v", rep)
	}
}

// TestWorker_FirstRunStartsFromOldestRow: no manifest row means a zero cursor,
// and the walk must start from the oldest row, not from "now".
func TestWorker_FirstRunStartsFromOldestRow(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	old := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 3}
	src.add(old, 1)
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	if rep := w.Tick(context.Background(), day.Add(9*24*time.Hour)); rep.Uploaded != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if _, done := src.recorded[pkey(old)]; !done {
		t.Fatal("oldest hour not archived")
	}
}

// TestWorker_SeeksScaleWithHoursNotRows: 177 rows in 3 hours cost the same
// number of seeks as 3 rows would — hours + 1 (the final "nothing sealed").
// (memSource.add spaces rows one minute apart, so at most 60 per hour.)
func TestWorker_SeeksScaleWithHoursNotRows(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	for _, h := range []int{9, 10, 11} {
		src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: h}, 59)
	}
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	// The shared fixture's env destination also archives "access" (the default
	// KISSOPS_ARCHIVE_CATEGORIES), which costs its own probe seek per tick —
	// fine in production, but this test counts the seeks of one stream, so
	// restrict the destination to the implicit "audit" category.
	w.deps.Resolver = NewResolver(&memDestStore{}, auditOnlyEnv(), nil)
	if rep := w.Tick(context.Background(), day.Add(14*time.Hour)); rep.Uploaded != 3 {
		t.Fatalf("report: %+v", rep)
	}
	if src.seeks != 4 {
		t.Fatalf("seeks = %d, want hours+1 = 4", src.seeks)
	}
}

// auditOnlyEnv is testWorker's env destination restricted to the implicit
// "audit" category, for tests that count seeks against a single stream.
func auditOnlyEnv() *domain.ArchiveDest {
	return DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s",
		"KISSOPS_ARCHIVE_PREFIX": "acme", "KISSOPS_ARCHIVE_CATEGORIES": "none"})
}

// emptyStreamSource reports a row on seek but streams nothing for it: the
// prune deleted the hour between the seek and the stream.
type emptyStreamSource struct{ *memSource }

func (e emptyStreamSource) StreamLogsForHour(context.Context, domain.HourPartition, func(domain.LogEvent) error) error {
	return nil
}

// TestWorker_EmptyStreamedHourDoesNotLoop: archiveHour records nothing for a
// zero-row hour, so the manifest cursor does not move; the walk's own cursor
// must, or the tick spins on that hour until HoursPerTick runs out.
func TestWorker_EmptyStreamedHourDoesNotLoop(t *testing.T) {
	src := newMemSource()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	for _, h := range []int{9, 10} {
		src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: h}, 1)
	}
	w := testWorker(t, src, newMemStore(), &memDestStore{})
	w.deps.Resolver = NewResolver(&memDestStore{}, auditOnlyEnv(), nil)
	w.deps.Source = emptyStreamSource{src}
	w.Tick(context.Background(), day.Add(13*time.Hour))
	if src.seeks != 3 {
		t.Fatalf("seeks = %d, want 3 (hour 9, hour 10, none left)", src.seeks)
	}
}
