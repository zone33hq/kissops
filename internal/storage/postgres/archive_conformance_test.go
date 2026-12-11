// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type archiveMeta interface {
	domain.ArchiveDestStore
	domain.ArchiveManifest
	domain.ArchiveLease
}

// TestArchiveStoreConformance walks the archive store's queries against the
// Postgres dialect: the NextLogAt seek, hour streaming, manifest,
// destinations with BYTEA, health, system-scope list, and lease.
func TestArchiveStoreConformance(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")
	ctx := tenant.With(context.Background(), "org_a")

	am, ok := stores.Meta.(archiveMeta)
	if !ok {
		t.Fatal("meta store lacks archive methods on postgres")
	}
	src, ok := stores.Events.(domain.LogArchiveSource)
	if !ok {
		t.Fatal("event store lacks LogArchiveSource on postgres")
	}

	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	now := day.Add(13*time.Hour + 30*time.Minute)
	var batch []domain.LogEvent
	add := func(cat string, h, m int, raw string) {
		batch = append(batch, domain.LogEvent{OrgID: "org_a", ProjectID: "p_org_a", Category: cat,
			Timestamp: day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute), Level: "info", Source: "t", Raw: []byte(raw)})
	}
	add("audit", 9, 5, "a1")
	add("audit", 9, 40, "a2")
	add("audit", 11, 1, "a3")
	add("access", 9, 2, "x1")
	add("audit", 12, 30, "a4")
	if err := stores.Events.IngestLogs(ctx, batch); err != nil {
		t.Fatal(err)
	}

	seekTS, seekOK, err := src.NextLogAt(ctx, "org_a", "p_org_a", "audit", time.Time{})
	if err != nil {
		t.Fatalf("NextLogAt on postgres: %v", err)
	}
	if !seekOK || !seekTS.Equal(day.Add(9*time.Hour+5*time.Minute)) {
		t.Fatalf("NextLogAt zero cursor = %v ok=%v, want 09:05 ok=true", seekTS, seekOK)
	}

	var streamed []string
	p := domain.HourPartition{OrgID: "org_a", ProjectID: "p_org_a", Category: "audit", Day: day, Hour: 9}
	if err := src.StreamLogsForHour(ctx, p, func(e domain.LogEvent) error {
		streamed = append(streamed, string(e.Raw))
		return nil
	}); err != nil || len(streamed) != 2 || streamed[0] != "a1" {
		t.Fatalf("stream: %v %v", streamed, err)
	}

	obj := &domain.ArchiveObject{HourPartition: p, Bucket: "b", ObjectKey: "k", Format: "jsonl.gz", RowCount: 2, SizeBytes: 10,
		SHA256: "s", MinTS: p.Start(), MaxTS: p.End(), WrittenAt: now}
	if err := am.RecordArchiveObject(ctx, obj); err != nil {
		t.Fatalf("RecordArchiveObject: %v", err)
	}
	if err := am.RecordArchiveObject(ctx, obj); err != nil {
		t.Fatalf("RecordArchiveObject upsert: %v", err)
	}
	seekTS2, seekOK2, err := src.NextLogAt(ctx, "org_a", "p_org_a", "audit", p.End())
	if err != nil {
		t.Fatalf("NextLogAt on postgres: %v", err)
	}
	if !seekOK2 || !seekTS2.Equal(day.Add(11*time.Hour+1*time.Minute)) {
		t.Fatalf("NextLogAt after recording hour 9 = %v ok=%v, want 11:01 ok=true", seekTS2, seekOK2)
	}
	last, err := am.LastArchiveObject(ctx, "org_a", "p_org_a", "audit")
	if err != nil || last == nil || last.Hour != 9 {
		t.Fatalf("last: %+v %v", last, err)
	}
	objs, err := am.ListArchiveObjects(ctx, domain.ArchiveQuery{OrgID: "org_a", ProjectID: "p_org_a", Since: day, Until: day.Add(24 * time.Hour)})
	if err != nil || len(objs) != 1 {
		t.Fatalf("list: %+v %v", objs, err)
	}
	stats, err := am.ArchiveStats(ctx, "org_a")
	if err != nil || len(stats) != 1 || stats[0].Objects != 1 {
		t.Fatalf("stats: %+v %v", stats, err)
	}

	d := &domain.ArchiveDest{OrgID: "org_a", ProjectID: "", Provider: "scaleway", Endpoint: "https://x", Region: "fr-par",
		Bucket: "b", Categories: []string{"access"}, AccessKey: "AK", SecretKeyEnc: []byte{1, 2, 3}, Enabled: true, CreatedAt: now, UpdatedAt: now}
	if err := am.UpsertArchiveDest(ctx, d); err != nil {
		t.Fatalf("UpsertArchiveDest: %v", err)
	}
	got, err := am.GetArchiveDest(ctx, "org_a", "")
	if err != nil || got == nil || string(got.SecretKeyEnc) != "\x01\x02\x03" || !got.Enabled {
		t.Fatalf("GetArchiveDest: %+v %v", got, err)
	}
	if err := am.RecordArchiveHealth(ctx, "org_a", "", now, nil); err != nil {
		t.Fatalf("health: %v", err)
	}
	all, err := am.ListArchiveDests(sys)
	if err != nil || len(all) != 1 {
		t.Fatalf("ListArchiveDests (system): %d %v", len(all), err)
	}

	ok1, err := am.AcquireLease(sys, "tiering", "A", time.Minute, now)
	if err != nil || !ok1 {
		t.Fatalf("lease A: %v %v", ok1, err)
	}
	ok2, _ := am.AcquireLease(sys, "tiering", "B", time.Minute, now.Add(10*time.Second))
	if ok2 {
		t.Fatal("B must not take a live lease")
	}
	ok3, _ := am.AcquireLease(sys, "tiering", "B", time.Minute, now.Add(2*time.Minute))
	if !ok3 {
		t.Fatal("B takes an expired lease")
	}
}

// TestNextLogAt_PostgresSeeksWithoutSeqScan: on Postgres the logs table is
// partitioned by category then by day, so the plan is a Merge Append of one
// index probe per day partition. A Seq Scan anywhere in it means the query
// went back to reading rows.
func TestNextLogAt_PostgresSeeksWithoutSeqScan(t *testing.T) {
	stores, _ := newStores(t)
	sys := tenant.AsSystem(context.Background())
	seedOrg(t, sys, stores, "org_a")
	ctx := tenant.With(context.Background(), "org_a")
	src := stores.Events.(domain.LogArchiveSource)

	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	var batch []domain.LogEvent
	// Enough rows, analyzed, that the planner's choice is the real one: on a
	// handful of rows it may pick a Seq Scan whatever the indexes are.
	for i := 0; i < 2000; i++ {
		batch = append(batch, domain.LogEvent{OrgID: "org_a", ProjectID: "p_org_a", Category: "access",
			Timestamp: day.Add(time.Duration(i) * 30 * time.Second), Level: "info", Source: "t", Raw: []byte("x")})
	}
	if err := stores.Events.IngestLogs(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.DB.SQL().ExecContext(sys, "ANALYZE logs"); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	got, ok, err := src.NextLogAt(ctx, "org_a", "p_org_a", "access", day.Add(5*time.Hour+time.Second))
	if err != nil || !ok || !got.Equal(day.Add(5*time.Hour+30*time.Second)) {
		t.Fatalf("NextLogAt = %v %v %v", got, ok, err)
	}

	// sqlstore rebinds ? to $n on Postgres (conn.go). The query text comes
	// from sqlstore.NextLogAtQuery, the exact string NextLogAt runs, so this
	// plan check cannot drift from it the way a copy-pasted literal could
	// (finding 5).
	rows, err := stores.DB.SQL().QueryContext(ctx, `EXPLAIN `+sqlstore.NextLogAtQuery,
		"org_a", "p_org_a", "access", "2026-09-10T00:00:00.000000000Z")
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if strings.Contains(plan.String(), "Seq Scan") {
		t.Fatalf("NextLogAt plans a Seq Scan on postgres:\n%s", plan.String())
	}

	// LastArchiveObject: equality on the leading three columns of the
	// (org_id, project_id, category, day, hour) primary key, newest first.
	// log_archive_objects is not partitioned, so this must be a plain index
	// scan on the PK — never a Seq Scan — whatever the manifest's size.
	// log_archive_objects has no rows in this test (only logs was seeded
	// above): a tiny or empty table is exactly when Postgres is most tempted
	// to pick a Seq Scan anyway, so this is the stricter check of the two.
	// The query text comes from sqlstore.LastArchiveObjectQuery, the exact
	// string LastArchiveObject runs, same reason as NextLogAtQuery above.
	manRows, err := stores.DB.SQL().QueryContext(ctx, `EXPLAIN `+sqlstore.LastArchiveObjectQuery,
		"org_a", "p_org_a", "audit")
	if err != nil {
		t.Fatalf("explain (LastArchiveObject): %v", err)
	}
	defer manRows.Close()
	var manPlan strings.Builder
	for manRows.Next() {
		var line string
		if err := manRows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		manPlan.WriteString(line + "\n")
	}
	if strings.Contains(manPlan.String(), "Seq Scan") {
		t.Fatalf("LastArchiveObject plans a Seq Scan on postgres:\n%s", manPlan.String())
	}
}
