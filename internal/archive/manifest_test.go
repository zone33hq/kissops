// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// memStore is an in-memory domain.ObjectStore for worker and manifest tests.
type memStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
	failPut error
	// failPutMatch fails Put for keys containing it, so one project on a
	// shared destination can fail while another succeeds.
	failPutMatch string
}

func newMemStore() *memStore { return &memStore{objects: map[string][]byte{}} }

func (m *memStore) Put(_ context.Context, key string, body io.ReadSeeker, size int64, _ string, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut != nil {
		return m.failPut
	}
	if m.failPutMatch != "" && strings.Contains(key, m.failPutMatch) {
		return errors.New("access denied: " + key)
	}
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return err
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	m.objects[key] = b
	m.puts++
	return nil
}
func (m *memStore) Get(_ context.Context, key string) (io.ReadCloser, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objects[key]
	if !ok {
		return nil, 0, &S3Error{Status: 404, Code: "NoSuchKey"}
	}
	return io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
}
func (m *memStore) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out, nil
}

func obj(hour int, sha, prev string) domain.ArchiveObject {
	return domain.ArchiveObject{
		HourPartition: domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC), Hour: hour},
		Bucket:        "b", ObjectKey: "k" + string(rune('0'+hour)), Format: Format, RowCount: 3, SizeBytes: 100,
		SHA256: sha, PrevSHA256: prev,
		MinTS: time.Date(2026, 9, 10, hour, 0, 1, 0, time.UTC), MaxTS: time.Date(2026, 9, 10, hour, 59, 0, 0, time.UTC),
		WrittenAt: time.Date(2026, 9, 10, hour+2, 0, 0, 0, time.UTC),
	}
}

func TestManifestLine_IsOneJSONObject(t *testing.T) {
	b, err := ManifestLine(obj(13, "aa", ""))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte("\n")) || bytes.Count(b, []byte("\n")) != 1 {
		t.Fatalf("one line: %q", b)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"org_id", "project_id", "category", "day", "hour", "object_key", "format", "row_count", "size_bytes", "sha256", "prev_sha256", "min_ts", "max_ts", "written_at"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
}

// TestWriteManifestDay_RewritesTheWholeDay: the day's manifest object is
// rendered from the rows it is given, so a re-run produces the same object
// rather than a second copy of the lines. That idempotence is what makes a
// failed manifest write recoverable — the old GET-append-PUT lost the line for
// good, because the next append re-read the object without it.
func TestWriteManifestDay_RewritesTheWholeDay(t *testing.T) {
	ctx := context.Background()
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	key := domain.ManifestKey("acme", "o1", day)
	s := newMemStore()
	objs := []domain.ArchiveObject{obj(14, "bb", "aa"), obj(13, "aa", "")}

	if err := WriteManifestDay(ctx, s, "acme", "o1", day, objs); err != nil {
		t.Fatal(err)
	}
	got := s.objects[key]
	if lines := bytes.Count(got, []byte("\n")); lines != 2 {
		t.Fatalf("want 2 lines got %d:\n%s", lines, got)
	}
	// Rendered in (project, category, hour) order whatever order they arrive in.
	if i13, i14 := bytes.Index(got, []byte(`"hour":13`)), bytes.Index(got, []byte(`"hour":14`)); i13 < 0 || i14 < 0 || i13 > i14 {
		t.Fatalf("hours out of order:\n%s", got)
	}

	if err := WriteManifestDay(ctx, s, "acme", "o1", day, objs); err != nil {
		t.Fatal(err)
	}
	if again := s.objects[key]; !bytes.Equal(again, got) {
		t.Fatalf("a re-run must write the same object:\n%s\n---\n%s", got, again)
	}
	if s.puts != 2 {
		t.Fatalf("puts %d, want one per call", s.puts)
	}
	// A day with nothing in it is a valid empty object, not an error.
	if err := WriteManifestDay(ctx, s, "acme", "o1", day.AddDate(0, 0, 1), nil); err != nil {
		t.Fatal(err)
	}
}
