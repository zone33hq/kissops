// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return db
}

func TestIngestAndSearchLogs(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	now := time.Date(2026, 5, 13, 20, 0, 0, 0, time.UTC)
	batch := []domain.LogEvent{
		{OrgID: "o1", ProjectID: "p1", Category: "app", Timestamp: now.Add(-2 * time.Second), Level: "info", Source: "web-1", Raw: []byte(`checkout.success amount=2300`)},
		{OrgID: "o1", ProjectID: "p1", Category: "access", Timestamp: now.Add(-1 * time.Second), Level: "info", Source: "web-1", Raw: []byte(`GET / 200 6ms`)},
		{OrgID: "o1", ProjectID: "p1", Category: "app", Timestamp: now, Level: "error", Source: "web-1", Raw: []byte(`checkout.failed gateway=stripe`)},
	}
	if err := s.IngestLogs(ctx, batch); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}

	got, err := s.SearchLogs(ctx, domain.LogQuery{OrgID: "o1", ProjectID: "p1", Limit: 50})
	if err != nil {
		t.Fatalf("SearchLogs: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len=%d want 3", len(got))
	}
	if got[0].Timestamp.Before(got[2].Timestamp) {
		t.Fatalf("results not ordered DESC by ts")
	}

	got, err = s.SearchLogs(ctx, domain.LogQuery{OrgID: "o1", ProjectID: "p1", Category: "access", Limit: 50})
	if err != nil || len(got) != 1 || got[0].Category != "access" {
		t.Fatalf("category filter broken: %v %+v", err, got)
	}

	got, err = s.SearchLogs(ctx, domain.LogQuery{OrgID: "o1", ProjectID: "p1", Search: "checkout", Limit: 50})
	if err != nil || len(got) != 2 {
		t.Fatalf("search broken: %v %d", err, len(got))
	}

	got, err = s.SearchLogs(ctx, domain.LogQuery{OrgID: "o1", ProjectID: "p1", Level: "error", Limit: 50})
	if err != nil || len(got) != 1 || got[0].Level != "error" {
		t.Fatalf("level filter broken: %v %+v", err, got)
	}
}

func TestContextLogs(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	base := time.Date(2026, 5, 13, 20, 0, 0, 0, time.UTC)
	var batch []domain.LogEvent
	for i := 0; i < 50; i++ {
		batch = append(batch, domain.LogEvent{
			OrgID: "o1", ProjectID: "p1", Category: "app",
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Level:     "info", Source: "web-1",
			Raw: []byte("line " + itoa(i)),
		})
	}
	if err := s.IngestLogs(ctx, batch); err != nil {
		t.Fatal(err)
	}

	around := base.Add(25 * time.Second)
	rows, err := s.ContextLogs(ctx, domain.ContextQuery{
		OrgID: "o1", ProjectID: "p1", Source: "web-1",
		Around: around, Before: 10, After: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 20 {
		t.Fatalf("len=%d want 20", len(rows))
	}
	// chronological order
	for i := 1; i < len(rows); i++ {
		if rows[i].Timestamp.Before(rows[i-1].Timestamp) {
			t.Fatalf("context not in chronological order")
		}
	}
}

func TestSearchLogsTenantIsolation(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	now := time.Date(2026, 5, 13, 20, 0, 0, 0, time.UTC)
	_ = s.IngestLogs(ctx, []domain.LogEvent{
		{OrgID: "o1", ProjectID: "p1", Category: "app", Timestamp: now, Raw: []byte("tenant A")},
		{OrgID: "o2", ProjectID: "p2", Category: "app", Timestamp: now, Raw: []byte("tenant B")},
	})
	got, _ := s.SearchLogs(ctx, domain.LogQuery{OrgID: "o1", ProjectID: "p1", Limit: 50})
	if len(got) != 1 || string(got[0].Raw) != "tenant A" {
		t.Fatalf("tenant isolation broken: %+v", got)
	}
}

// itoa is a tiny helper to avoid importing strconv only for tests.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}
