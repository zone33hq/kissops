// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestHealthView_MergesRowsEnvAndFloors(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	dests := &memDestStore{}
	fail := now.Add(-time.Hour)
	sealed, _ := mustSealer().Seal("secret")
	_ = dests.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "", Bucket: "b", AccessKey: "a", SecretKeyEnc: sealed, Enabled: true,
		ConsecutiveFailures: 4, LastError: "boom", LastSuccessAt: &fail})
	_ = dests.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "p1", Bucket: "b", AccessKey: "a", SecretKeyEnc: sealed, Enabled: true,
		ConsecutiveFailures: 2, LastError: LostError(5, "access").Error(), LastSuccessAt: &fail})
	env := DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s"})
	envHealth := NewEnvHealth()
	envHealth.Record("o2", now, errors.New("env boom"))
	envHealth.Record("o2", now, errors.New("env boom"))
	envHealth.RecordLost("o2", 3)

	src := newMemSource()
	t3 := now.Add(-3 * time.Hour)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: t3.Truncate(24 * time.Hour), Hour: t3.Hour()}, 1)

	hv := &HealthView{Dests: dests, Env: env, EnvHealth: envHealth,
		Source: src, Manifest: src,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}, "o2": {"p9"}}},
		Resolver: NewResolver(dests, env, mustSealer()), SealLag: time.Hour}

	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if err != nil || len(rows) != 2 {
		t.Fatalf("o1: %+v %v", rows, err)
	}
	if rows[0].Source != "org" || rows[0].ConsecutiveFailures != 4 || rows[0].BehindSince == nil || !rows[0].BehindSince.Equal(t3.Truncate(time.Hour)) || rows[0].LostHours != 0 {
		t.Fatalf("o1 org row: %+v", rows[0])
	}
	if rows[1].Source != "project" || rows[1].ProjectID != "p1" || rows[1].ConsecutiveFailures != 2 || rows[1].LostHours != 5 {
		t.Fatalf("o1 project row: %+v", rows[1])
	}
	rows, err = hv.ListArchiveHealth(ctx, "o2")
	if err != nil || len(rows) != 1 || rows[0].Source != "env" || rows[0].ConsecutiveFailures != 2 || rows[0].LostHours != 3 {
		t.Fatalf("o2: %+v %v", rows, err)
	}
	// A successful pass clears LostHours too, so archive_lost auto-resolves.
	envHealth.Record("o2", now, nil)
	if h := envHealth.Get("o2"); h.LostHours != 0 || h.ConsecutiveFailures != 0 {
		t.Fatalf("lost hours and failures must clear on success: %+v", h)
	}
	rows, _ = hv.ListArchiveHealth(ctx, "o3")
	if len(rows) != 1 || rows[0].ConsecutiveFailures != 0 {
		t.Fatalf("o3 env with no history: %+v", rows)
	}
}

// TestHealthView_UnentitledOrgSkipsDestinationReadAndGauge: a starter org
// with an env destination and old sealed rows must not be shown a growing
// BehindSince (spec finding 1). The gate must fire before any destination
// read or seek, not just before the gauge.
func TestHealthView_UnentitledOrgSkipsDestinationReadAndGauge(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	env := DestFromEnv(map[string]string{"KISSOPS_ARCHIVE_ENABLED": "true", "KISSOPS_ARCHIVE_ENDPOINT": "https://x",
		"KISSOPS_ARCHIVE_BUCKET": "b", "KISSOPS_ARCHIVE_ACCESS_KEY": "a", "KISSOPS_ARCHIVE_SECRET_KEY": "s"})
	envHealth := NewEnvHealth()
	src := newMemSource()
	old := now.Add(-30 * 24 * time.Hour)
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: old.Truncate(24 * time.Hour), Hour: old.Hour()}, 1)

	hv := &HealthView{Env: env, EnvHealth: envHealth, Source: src, Manifest: src,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(&memDestStore{}, env, nil), SealLag: time.Hour,
		Entitled: func(domain.OrgID) (bool, error) { return false, nil }}

	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if rows != nil || err != nil {
		t.Fatalf("unentitled org: rows=%+v err=%v", rows, err)
	}
	if src.seeks != 0 {
		t.Fatalf("unentitled org must not seek at all: seeks=%d", src.seeks)
	}
}

// TestHealthView_EntitlementLookupErrorReturnsErrorNoReads: a lookup error
// must not be treated like "not entitled" — that returned (nil, nil), which
// auto-resolves any open stalled/lost alert on a single metadata-DB blip.
// The view must return the error (the trigger then pages
// archive_health_unknown) and read no destination at all.
func TestHealthView_EntitlementLookupErrorReturnsErrorNoReads(t *testing.T) {
	ctx := context.Background()
	src := newMemSource()
	dests := &memDestStore{}
	hv := &HealthView{Dests: dests, Source: src, Manifest: src,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(dests, nil, mustSealer()),
		Entitled: func(domain.OrgID) (bool, error) { return false, errors.New("org lookup: db unavailable") }}

	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if err == nil {
		t.Fatalf("a lookup error must be returned, not read as (nil, nil): rows=%+v", rows)
	}
	if rows != nil {
		t.Fatalf("no destination reads on a lookup error: %+v", rows)
	}
	if src.seeks != 0 {
		t.Fatalf("no seeks either: %d", src.seeks)
	}
}

// failingProjectDestStore fails GetArchiveDest for one project only, so the
// per-project loop can be tested without losing every other project's row.
type failingProjectDestStore struct {
	*memDestStore
	failProject domain.ProjectID
	err         error
}

func (f *failingProjectDestStore) GetArchiveDest(ctx context.Context, o domain.OrgID, p domain.ProjectID) (*domain.ArchiveDest, error) {
	if p == f.failProject {
		return nil, f.err
	}
	return f.memDestStore.GetArchiveDest(ctx, o, p)
}

// TestHealthView_ProjectDestReadErrorSurfacesWithTheRowsReadSoFar: finding
// 3. GetArchiveDest failing for one project used to be silently skipped,
// hiding a persistent read error behind what looked like a healthy org with
// one fewer project. The fix keeps reading the other projects and returns
// the error alongside every row that was read fine, including the org row.
func TestHealthView_ProjectDestReadErrorSurfacesWithTheRowsReadSoFar(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	sealed, _ := mustSealer().Seal("secret")
	inner := &memDestStore{}
	_ = inner.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "", Bucket: "b", AccessKey: "a",
		SecretKeyEnc: sealed, Enabled: true, ConsecutiveFailures: 1})
	_ = inner.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "p2", Bucket: "b2", AccessKey: "a",
		SecretKeyEnc: sealed, Enabled: true})
	dests := &failingProjectDestStore{memDestStore: inner, failProject: "p1", err: errors.New("sealed secret: bad key")}

	hv := &HealthView{Dests: dests,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1", "p2"}}},
		Resolver: NewResolver(inner, nil, mustSealer()), SealLag: time.Hour, now: func() time.Time { return now }}

	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if err == nil || !strings.Contains(err.Error(), "p1") {
		t.Fatalf("a project destination read error must be returned, naming the project: rows=%+v err=%v", rows, err)
	}
	if len(rows) != 2 || rows[0].Source != "org" || rows[1].Source != "project" || rows[1].ProjectID != "p2" {
		t.Fatalf("rows read successfully (org + p2) must survive the p1 error: %+v", rows)
	}
}

// TestHealthView_AllProjectDestReadsFailReturnsErrorNotNilNil: with
// project-only destinations (no org row, no env), a persistent read error on
// every project used to yield (nil, nil) — nothing visible on /logs at all.
func TestHealthView_AllProjectDestReadsFailReturnsErrorNotNilNil(t *testing.T) {
	ctx := context.Background()
	dests := &failingProjectDestStore{memDestStore: &memDestStore{}, failProject: "p1", err: errors.New("db unavailable")}
	hv := &HealthView{Dests: dests,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(&memDestStore{}, nil, mustSealer())}

	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if err == nil {
		t.Fatalf("a project-only org whose only destination read fails must not come back (nil, nil): rows=%+v", rows)
	}
	if len(rows) != 0 {
		t.Fatalf("no row was ever read successfully: %+v", rows)
	}
}

func TestLostHoursFromError_RoundTripsAndRejectsUnrelatedMessages(t *testing.T) {
	if n := LostHoursFromError(LostError(4, "audit").Error()); n != 4 {
		t.Fatalf("round trip: got %d", n)
	}
	if n := LostHoursFromError("403 AccessDenied"); n != 0 {
		t.Fatalf("unrelated message must parse to 0: got %d", n)
	}
	if n := LostHoursFromError(""); n != 0 {
		t.Fatalf("empty message must parse to 0: got %d", n)
	}
}

func mustSealer() *Sealer {
	s, _ := NewSealer("0123456789abcdef0123456789abcdef")
	return s
}

// TestHealthView_CachesResultAndError: the trigger asks every 30s per org.
// Both an answer and a failure are reused for healthTTL — the old cache
// skipped failures, so a timing-out query ran on every single page load.
func TestHealthView_CachesResultAndError(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	now := start
	dests := &memDestStore{}
	sealed, _ := mustSealer().Seal("secret")
	_ = dests.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "", Bucket: "b", AccessKey: "a",
		SecretKeyEnc: sealed, Enabled: true, ConsecutiveFailures: 2, LastError: "403 AccessDenied"})
	src := newMemSource()
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: start.Truncate(24 * time.Hour), Hour: 8}, 1)
	hv := &HealthView{Dests: dests, Source: src, Manifest: src,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(dests, nil, mustSealer()), SealLag: time.Hour, now: func() time.Time { return now }}

	firstRows, err := hv.ListArchiveHealth(ctx, "o1")
	if err != nil || firstRows[0].BehindSince == nil {
		t.Fatalf("first: %+v %v", firstRows, err)
	}
	firstSince := *firstRows[0].BehindSince
	seeks := src.seeks
	now = start.Add(healthTTL - time.Second)
	_, _ = hv.ListArchiveHealth(ctx, "o1")
	if src.seeks != seeks {
		t.Fatal("result not reused inside the TTL")
	}
	// Past the TTL with a failing source: the error is returned, then cached.
	now = start.Add(healthTTL + time.Second)
	src.seekErr = errors.New("statement timeout")
	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if err == nil {
		t.Fatal("a failed computation must be an error (spec D6), not an empty gauge")
	}
	// The destination rows were still read successfully; only the gauge
	// failed. Discarding them would hide "403 AccessDenied" behind an
	// unrelated seek error for the whole TTL. The previous good BehindSince
	// must also survive the error: resetting it to nil would auto-resolve an
	// age-based archive_stalled alert for healthTTL and then reopen it next
	// tick, a flap the failure counters alone cannot see (finding 2).
	if len(rows) != 1 || rows[0].ConsecutiveFailures != 2 || rows[0].LastError != "403 AccessDenied" ||
		rows[0].BehindSince == nil || !rows[0].BehindSince.Equal(firstSince) {
		t.Fatalf("destination rows and the previous BehindSince must survive a gauge error: %+v (want BehindSince %v)", rows, firstSince)
	}
	seeks = src.seeks
	rows, err = hv.ListArchiveHealth(ctx, "o1")
	if err == nil || src.seeks != seeks {
		t.Fatalf("error must be cached too: err=%v seeks %d -> %d", err, seeks, src.seeks)
	}
	if len(rows) != 1 || rows[0].ConsecutiveFailures != 2 || rows[0].BehindSince == nil || !rows[0].BehindSince.Equal(firstSince) {
		t.Fatalf("cached error must still carry the destination rows and the previous BehindSince: %+v", rows)
	}
}

// TestHealthView_CancelledContextIsNeverCached: an aborted /logs page load
// must not poison the cache with context.Canceled / context.DeadlineExceeded
// — that would show "status unknown" and nil BehindSince for healthTTL,
// flapping an age-based archive_stalled alert that the counters alone would
// not have resolved (finding 2a).
func TestHealthView_CancelledContextIsNeverCached(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	dests := &memDestStore{}
	sealed, _ := mustSealer().Seal("secret")
	_ = dests.UpsertArchiveDest(ctx, &domain.ArchiveDest{OrgID: "o1", ProjectID: "", Bucket: "b", AccessKey: "a",
		SecretKeyEnc: sealed, Enabled: true})
	src := newMemSource()
	src.add(domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: start.Truncate(24 * time.Hour), Hour: 8}, 1)
	hv := &HealthView{Dests: dests, Source: src, Manifest: src,
		Projects: memProjects{byOrg: map[domain.OrgID][]domain.ProjectID{"o1": {"p1"}}},
		Resolver: NewResolver(dests, nil, mustSealer()), SealLag: time.Hour, now: func() time.Time { return start }}

	src.seekErr = context.Canceled
	seeks := src.seeks
	rows, err := hv.ListArchiveHealth(ctx, "o1")
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled computation must surface the error: rows=%+v err=%v", rows, err)
	}
	if src.seeks != seeks+1 {
		t.Fatalf("want one seek attempt, got %d -> %d", seeks, src.seeks)
	}
	// Still well inside healthTTL: a cancellation must never be cached, so
	// the very next call — now with a live context — recomputes rather than
	// reusing "status unknown".
	src.seekErr = nil
	seeks = src.seeks
	rows, err = hv.ListArchiveHealth(ctx, "o1")
	if err != nil || len(rows) != 1 || rows[0].BehindSince == nil {
		t.Fatalf("after recovery: rows=%+v err=%v", rows, err)
	}
	if src.seeks != seeks+1 {
		t.Fatalf("a cancelled computation must not be cached: expected one fresh seek, got %d -> %d", seeks, src.seeks)
	}
}
