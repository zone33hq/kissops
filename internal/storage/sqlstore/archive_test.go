// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestArchiveDest_UpsertGetListAndHealth(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	orgID, _, _ := seedStatusFixture(t, ctx, m, "cron", now)

	d := &domain.ArchiveDest{
		OrgID: orgID, ProjectID: "", Provider: "scaleway", Endpoint: "https://s3.fr-par.scw.cloud", Region: "fr-par",
		Bucket: "acme-audit", Prefix: "kissops", Categories: []string{"access"}, AccessKey: "AK",
		SecretKeyEnc: []byte{1, 2, 3}, PathStyle: false, SSE: "AES256", Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := m.UpsertArchiveDest(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetArchiveDest(ctx, orgID, "")
	if err != nil || got == nil {
		t.Fatalf("get: %+v %v", got, err)
	}
	if got.Bucket != "acme-audit" || got.Region != "fr-par" || len(got.Categories) != 1 || got.Categories[0] != "access" || string(got.SecretKeyEnc) != "\x01\x02\x03" || got.SSE != "AES256" || !got.Enabled {
		t.Fatalf("round trip: %+v", got)
	}
	if missing, err := m.GetArchiveDest(ctx, orgID, "nope"); err != nil || missing != nil {
		t.Fatalf("missing project row: %+v %v", missing, err)
	}

	// Upsert updates in place and keeps created_at.
	d.Bucket = "acme-audit-2"
	d.UpdatedAt = now.Add(time.Hour)
	if err := m.UpsertArchiveDest(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, _ = m.GetArchiveDest(ctx, orgID, "")
	if got.Bucket != "acme-audit-2" || !got.CreatedAt.Equal(now) {
		t.Fatalf("update: %+v", got)
	}

	all, err := m.ListArchiveDests(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("list: %d %v", len(all), err)
	}

	// Health: failure increments, success resets.
	if err := m.RecordArchiveHealth(ctx, orgID, "", now, errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	_ = m.RecordArchiveHealth(ctx, orgID, "", now.Add(time.Minute), errors.New("boom 2"))
	got, _ = m.GetArchiveDest(ctx, orgID, "")
	if got.ConsecutiveFailures != 2 || got.LastError != "boom 2" || got.LastSuccessAt != nil {
		t.Fatalf("after failures: %+v", got)
	}
	if err := m.RecordArchiveHealth(ctx, orgID, "", now.Add(2*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	got, _ = m.GetArchiveDest(ctx, orgID, "")
	if got.ConsecutiveFailures != 0 || got.LastError != "" || got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("after success: %+v", got)
	}

	if err := m.RecordArchiveTest(ctx, orgID, "", now, errors.New("403")); err != nil {
		t.Fatal(err)
	}
	if err := m.RecordArchiveVerify(ctx, orgID, "", now, `{"delete_refused":true}`); err != nil {
		t.Fatal(err)
	}
	got, _ = m.GetArchiveDest(ctx, orgID, "")
	if got.LastTestError != "403" || got.LastTestAt == nil || got.VerifyJSON != `{"delete_refused":true}` || got.LastVerifyAt == nil {
		t.Fatalf("test/verify: %+v", got)
	}
}

func TestArchiveManifest_RecordListLastStats(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	orgID, projectID, _ := seedStatusFixture(t, ctx, m, "cron", now)
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)

	mk := func(hour int, sha, prev string) *domain.ArchiveObject {
		return &domain.ArchiveObject{
			HourPartition: domain.HourPartition{OrgID: orgID, ProjectID: projectID, Category: "audit", Day: day, Hour: hour},
			Bucket:        "b", ObjectKey: "k", Format: "jsonl.gz", RowCount: 10, SizeBytes: 500, SHA256: sha, PrevSHA256: prev,
			MinTS: day.Add(time.Duration(hour) * time.Hour), MaxTS: day.Add(time.Duration(hour)*time.Hour + 59*time.Minute), WrittenAt: now,
		}
	}
	for _, o := range []*domain.ArchiveObject{mk(9, "a", ""), mk(10, "b", "a"), mk(11, "c", "b")} {
		if err := m.RecordArchiveObject(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	// Re-recording the same hour replaces the row (crash-repair rewrite).
	if err := m.RecordArchiveObject(ctx, mk(11, "c2", "b")); err != nil {
		t.Fatal(err)
	}

	last, err := m.LastArchiveObject(ctx, orgID, projectID, "audit")
	if err != nil || last == nil || last.Hour != 11 || last.SHA256 != "c2" {
		t.Fatalf("last: %+v %v", last, err)
	}
	if none, err := m.LastArchiveObject(ctx, orgID, projectID, "access"); err != nil || none != nil {
		t.Fatalf("last none: %+v %v", none, err)
	}

	// Window 09:30 -> 10:30 overlaps hours 9 and 10, newest first.
	objs, err := m.ListArchiveObjects(ctx, domain.ArchiveQuery{OrgID: orgID, ProjectID: projectID, Category: "audit",
		Since: day.Add(9*time.Hour + 30*time.Minute), Until: day.Add(10*time.Hour + 30*time.Minute)})
	if err != nil || len(objs) != 2 || objs[0].Hour != 10 || objs[1].Hour != 9 {
		t.Fatalf("list window: %+v %v", objs, err)
	}
	objs, _ = m.ListArchiveObjects(ctx, domain.ArchiveQuery{OrgID: orgID, ProjectID: projectID, Since: day, Until: day.Add(24 * time.Hour), Limit: 2})
	if len(objs) != 2 || objs[0].Hour != 11 {
		t.Fatalf("list any category limit: %+v", objs)
	}

	stats, err := m.ArchiveStats(ctx, orgID)
	if err != nil || len(stats) != 1 || stats[0].Objects != 3 || stats[0].SizeBytes != 1500 || !stats[0].OldestHour.Equal(day.Add(9*time.Hour)) || !stats[0].NewestHour.Equal(day.Add(11*time.Hour)) {
		t.Fatalf("stats: %+v %v", stats, err)
	}
	if n, _ := m.CountArchiveObjects(ctx, orgID); n != 3 {
		t.Fatalf("count %d", n)
	}
}

func TestArchiveLease_AcquireRenewExpire(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)

	ok, err := m.AcquireLease(ctx, "tiering", "A", time.Minute, now)
	if err != nil || !ok {
		t.Fatalf("A first: %v %v", ok, err)
	}
	ok, _ = m.AcquireLease(ctx, "tiering", "B", time.Minute, now.Add(10*time.Second))
	if ok {
		t.Fatal("B must not take a live lease")
	}
	ok, _ = m.AcquireLease(ctx, "tiering", "A", time.Minute, now.Add(30*time.Second))
	if !ok {
		t.Fatal("A renews its own lease")
	}
	ok, _ = m.AcquireLease(ctx, "tiering", "B", time.Minute, now.Add(2*time.Minute))
	if !ok {
		t.Fatal("B takes an expired lease")
	}
}
