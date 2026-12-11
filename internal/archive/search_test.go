// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// seedArchive writes n hours of `perHour` rows each into store and returns
// the manifest rows, newest first, the way ListArchiveObjects would.
func seedArchive(t *testing.T, store *memStore, day time.Time, hours []int, perHour int) []domain.ArchiveObject {
	t.Helper()
	var objs []domain.ArchiveObject
	for _, h := range hours {
		p := domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: h}
		var evts []domain.LogEvent
		for i := 0; i < perHour; i++ {
			evts = append(evts, domain.LogEvent{Timestamp: p.Start().Add(time.Duration(i) * time.Minute), Level: "info", Source: "auth",
				Raw: []byte(`{"actor":"alice","seq":` + itoa2(i) + `,"hour":` + itoa2(h) + `}`)})
		}
		var buf bytes.Buffer
		res, _ := WriteJSONL(&buf, eventsSource(evts))
		key := p.ObjectKey("acme")
		store.objects[key] = buf.Bytes()
		sum := sha256.Sum256(buf.Bytes())
		objs = append([]domain.ArchiveObject{{HourPartition: p, Bucket: "b", ObjectKey: key, Format: Format, RowCount: res.Rows,
			SizeBytes: int64(buf.Len()), SHA256: hex.EncodeToString(sum[:]), MinTS: res.MinTS, MaxTS: res.MaxTS}}, objs...)
	}
	return objs
}

type listManifest struct{ objs []domain.ArchiveObject }

func (l listManifest) ListArchiveObjects(_ context.Context, q domain.ArchiveQuery) ([]domain.ArchiveObject, error) {
	var out []domain.ArchiveObject
	for _, o := range l.objs {
		if !o.MaxTS.Before(q.Since) && o.MinTS.Before(q.Until) {
			out = append(out, o)
		}
	}
	return out, nil
}
func (l listManifest) RecordArchiveObject(context.Context, *domain.ArchiveObject) error { return nil }
func (l listManifest) LastArchiveObject(context.Context, domain.OrgID, domain.ProjectID, string) (*domain.ArchiveObject, error) {
	return nil, nil
}
func (l listManifest) ArchiveStats(context.Context, domain.OrgID) ([]domain.ArchiveProjectStats, error) {
	return nil, nil
}
func (l listManifest) CountArchiveObjects(context.Context, domain.OrgID) (int64, error) {
	return 0, nil
}

func TestSearch_WindowNewestFirstAndFilter(t *testing.T) {
	store := newMemStore()
	day := time.Date(2026, 8, 14, 0, 0, 0, 0, time.UTC)
	objs := seedArchive(t, store, day, []int{9, 10, 11, 12}, 5)
	open := func(domain.ArchiveDest) (domain.ObjectStore, error) { return store, nil }
	q := domain.ArchiveQuery{OrgID: "o1", ProjectID: "p1", Category: "audit", Since: day.Add(10 * time.Hour), Until: day.Add(12 * time.Hour)}
	rows, stats, err := Search(context.Background(), listManifest{objs}, open, domain.ArchiveDest{Prefix: "acme"}, q,
		domain.RowFilter{Search: `"seq":03`, Since: q.Since, Until: q.Until}, Budget{MaxObjects: 200, MaxBytes: 1 << 30, Timeout: 30 * time.Second, MaxRows: 200})
	if err != nil {
		t.Fatal(err)
	}
	if stats.ObjectsScanned != 2 || stats.Truncated || len(rows) != 2 {
		t.Fatalf("stats %+v rows %d", stats, len(rows))
	}
	if !rows[0].Timestamp.After(rows[1].Timestamp) {
		t.Fatalf("newest first: %v %v", rows[0].Timestamp, rows[1].Timestamp)
	}
	if !stats.CoveredFrom.Equal(day.Add(10 * time.Hour)) {
		t.Fatalf("covered from %v", stats.CoveredFrom)
	}
}

func TestSearch_BudgetTruncatesLoudly(t *testing.T) {
	store := newMemStore()
	day := time.Date(2026, 8, 14, 0, 0, 0, 0, time.UTC)
	objs := seedArchive(t, store, day, []int{9, 10, 11, 12}, 5)
	open := func(domain.ArchiveDest) (domain.ObjectStore, error) { return store, nil }
	q := domain.ArchiveQuery{OrgID: "o1", ProjectID: "p1", Category: "audit", Since: day, Until: day.Add(24 * time.Hour)}
	_, stats, err := Search(context.Background(), listManifest{objs}, open, domain.ArchiveDest{Prefix: "acme"}, q,
		domain.RowFilter{}, Budget{MaxObjects: 2, MaxBytes: 1 << 30, Timeout: 30 * time.Second, MaxRows: 200})
	if err != nil || !stats.Truncated || stats.ObjectsScanned != 2 || !stats.CoveredFrom.Equal(day.Add(11*time.Hour)) {
		t.Fatalf("truncation: %+v %v", stats, err)
	}
	_, stats, _ = Search(context.Background(), listManifest{objs}, open, domain.ArchiveDest{Prefix: "acme"}, q,
		domain.RowFilter{}, Budget{MaxObjects: 200, MaxBytes: 1 << 30, Timeout: 30 * time.Second, MaxRows: 7})
	if !stats.Truncated || stats.Matches != 7 || stats.TruncatedReason == "" {
		t.Fatalf("row cap: %+v", stats)
	}
}

func TestSearch_MissingObjectIsCountedNotFatal(t *testing.T) {
	store := newMemStore()
	day := time.Date(2026, 8, 14, 0, 0, 0, 0, time.UTC)
	objs := seedArchive(t, store, day, []int{9, 10}, 2)
	delete(store.objects, objs[0].ObjectKey)
	open := func(domain.ArchiveDest) (domain.ObjectStore, error) { return store, nil }
	rows, stats, err := Search(context.Background(), listManifest{objs}, open, domain.ArchiveDest{Prefix: "acme"},
		domain.ArchiveQuery{OrgID: "o1", ProjectID: "p1", Since: day, Until: day.Add(24 * time.Hour)}, domain.RowFilter{},
		Budget{MaxObjects: 10, MaxBytes: 1 << 20, Timeout: time.Minute, MaxRows: 100})
	if err != nil || stats.ObjectsMissing != 1 || len(rows) != 2 {
		t.Fatalf("missing: rows=%d stats=%+v err=%v", len(rows), stats, err)
	}
}

func TestContextFromObject(t *testing.T) {
	store := newMemStore()
	day := time.Date(2026, 8, 14, 0, 0, 0, 0, time.UTC)
	objs := seedArchive(t, store, day, []int{9}, 50)
	at := day.Add(9*time.Hour + 25*time.Minute)
	rows, err := ContextFromObject(context.Background(), store, objs[0], at, 3)
	if err != nil || len(rows) != 7 || !rows[3].Timestamp.Equal(at) {
		t.Fatalf("context: %d rows err=%v", len(rows), err)
	}
}

// failingStore answers Get with a non-404 error for one key, the way a
// transient 403 from the bucket does.
type failingStore struct {
	*memStore
	failKey string
}

func (f *failingStore) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if key == f.failKey {
		return nil, 0, &S3Error{Status: 403, Code: "AccessDenied", Message: "transient"}
	}
	return f.memStore.Get(ctx, key)
}

func TestSearch_UnreadableObjectIsCountedNotFatal(t *testing.T) {
	store := newMemStore()
	day := time.Date(2026, 8, 14, 0, 0, 0, 0, time.UTC)
	objs := seedArchive(t, store, day, []int{9, 10, 11}, 2)
	fs := &failingStore{memStore: store, failKey: objs[1].ObjectKey}
	open := func(domain.ArchiveDest) (domain.ObjectStore, error) { return fs, nil }
	rows, stats, err := Search(context.Background(), listManifest{objs}, open, domain.ArchiveDest{Prefix: "acme"},
		domain.ArchiveQuery{OrgID: "o1", ProjectID: "p1", Since: day, Until: day.Add(24 * time.Hour)}, domain.RowFilter{},
		Budget{MaxObjects: 10, MaxBytes: 1 << 20, Timeout: time.Minute, MaxRows: 100})
	if err != nil {
		t.Fatalf("a transient per-object error must not fail the scan: %v", err)
	}
	if stats.ObjectsFailed != 1 || len(stats.FailedKeys) != 1 || stats.FailedKeys[0] != objs[1].ObjectKey {
		t.Fatalf("failed accounting: %+v", stats)
	}
	if stats.ObjectsScanned != 2 || len(rows) != 4 {
		t.Fatalf("other objects still scanned: scanned=%d rows=%d", stats.ObjectsScanned, len(rows))
	}
}
