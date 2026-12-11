// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// readRollup reads one ping_rollup_daily row straight out of the table. The
// rollup's whole point is that the read path never touches ping_events, so the
// write path is asserted against the stored row, not against a query that
// could recompute it.
func readRollup(t *testing.T, db *DB, orgID, monitorID, day string) (oks, fails, sumMS, maxMS int64, buckets [domain.LatencyBucketCount]int64) {
	t.Helper()
	cols := "oks, fails, sum_ms, max_ms"
	for i := 0; i < domain.LatencyBucketCount; i++ {
		cols += ", b" + strconv.Itoa(i)
	}
	dest := []any{&oks, &fails, &sumMS, &maxMS}
	for i := range buckets {
		dest = append(dest, &buckets[i])
	}
	err := db.SQL().QueryRowContext(context.Background(),
		`SELECT `+cols+` FROM ping_rollup_daily WHERE org_id = ? AND monitor_id = ? AND day = ?`,
		orgID, monitorID, day).Scan(dest...)
	if err != nil {
		t.Fatalf("read rollup %s/%s: %v", monitorID, day, err)
	}
	return oks, fails, sumMS, maxMS, buckets
}

func TestRecordPingRollsUpDaily(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	day1 := time.Date(2026, 10, 6, 10, 0, 0, 0, time.UTC)
	pings := []struct {
		at     time.Time
		status string
		ms     int64
	}{
		{day1, "ok", 120},                        // bucket 5 (<=250)
		{day1.Add(time.Minute), "ok", 80},        // bucket 4 (<=100)
		{day1.Add(2 * time.Minute), "fail", 500}, // excluded from latency
		{day1.AddDate(0, 0, 1), "ok", 200},       // next day, bucket 5
	}
	for _, p := range pings {
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: "o1", MonitorID: "mon1", Timestamp: p.at, Status: p.status, DurationMS: p.ms,
		}); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}

	oks, fails, sumMS, maxMS, buckets := readRollup(t, db, "o1", "mon1", "2026-10-06")
	if oks != 2 || fails != 1 {
		t.Errorf("day1 counts: oks=%d fails=%d, want 2/1", oks, fails)
	}
	// 120+80 only: a 500ms timeout must not enter the latency numbers.
	if sumMS != 200 || maxMS != 120 {
		t.Errorf("day1 latency: sum=%d max=%d, want 200/120", sumMS, maxMS)
	}
	want := [domain.LatencyBucketCount]int64{}
	want[4] = 1
	want[5] = 1
	if buckets != want {
		t.Errorf("day1 buckets: %v, want %v", buckets, want)
	}

	oks, fails, sumMS, maxMS, buckets = readRollup(t, db, "o1", "mon1", "2026-10-07")
	if oks != 1 || fails != 0 || sumMS != 200 || maxMS != 200 {
		t.Errorf("day2: oks=%d fails=%d sum=%d max=%d, want 1/0/200/200", oks, fails, sumMS, maxMS)
	}
	want = [domain.LatencyBucketCount]int64{}
	want[5] = 1
	if buckets != want {
		t.Errorf("day2 buckets: %v, want %v", buckets, want)
	}
}

func TestRecordPingRollupIsPerTenantAndMonitor(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	at := time.Date(2026, 10, 6, 10, 0, 0, 0, time.UTC)
	for _, ev := range []*domain.PingEvent{
		{OrgID: "o1", MonitorID: "mon1", Timestamp: at, Status: "ok", DurationMS: 10},
		{OrgID: "o1", MonitorID: "mon2", Timestamp: at, Status: "ok", DurationMS: 10},
		{OrgID: "o2", MonitorID: "mon1", Timestamp: at, Status: "fail"},
	} {
		if err := s.RecordPing(ctx, ev); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}

	if oks, fails, _, _, _ := readRollup(t, db, "o1", "mon1", "2026-10-06"); oks != 1 || fails != 0 {
		t.Errorf("o1/mon1: oks=%d fails=%d, want 1/0", oks, fails)
	}
	if oks, fails, _, _, _ := readRollup(t, db, "o2", "mon1", "2026-10-06"); oks != 0 || fails != 1 {
		t.Errorf("o2/mon1 must not merge with o1/mon1: oks=%d fails=%d, want 0/1", oks, fails)
	}
}

// seedPings records n probes for a monitor starting at `from`, one per minute,
// failing every `failEvery`-th probe (0 = never).
func seedPings(t *testing.T, s *EventStore, orgID, monitorID string, from time.Time, n, failEvery int, ms int64) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < n; i++ {
		status := "ok"
		if failEvery > 0 && i%failEvery == failEvery-1 {
			status = "fail"
		}
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: domain.OrgID(orgID), MonitorID: domain.PingMonitorID(monitorID),
			Timestamp: from.Add(time.Duration(i) * time.Minute), Status: status, DurationMS: ms,
		}); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}
}

func TestUptimeWindowsForOrgSumsTheWindow(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	day0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	// mon1: 100 probes/day for 3 days, every 10th fails → 90 ok / 10 fail a day.
	for d := 0; d < 3; d++ {
		seedPings(t, s, "o1", "mon1", day0.AddDate(0, 0, d), 100, 10, 42)
	}
	seedPings(t, s, "o1", "mon2", day0, 10, 0, 7)
	seedPings(t, s, "o2", "mon3", day0, 10, 0, 7)

	got, err := s.UptimeWindowsForOrg(ctx, "o1", day0, day0.AddDate(0, 0, 2))
	if err != nil {
		t.Fatalf("UptimeWindowsForOrg: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d monitors, want 2 (mon1, mon2) — other tenants must not appear", len(got))
	}
	w := got["mon1"]
	if w.OKs != 270 || w.Fails != 30 {
		t.Errorf("mon1 over 3 days: oks=%d fails=%d, want 270/30", w.OKs, w.Fails)
	}
	if pct := w.UptimePct(); pct != 90 {
		t.Errorf("mon1 UptimePct() = %v, want 90", pct)
	}
	if p := w.Percentile(0.95); p != 50 {
		t.Errorf("mon1 p95 = %d, want 50 (42ms → <=50 bucket)", p)
	}

	// A window that ends before the data starts sees nothing.
	before, err := s.UptimeWindowsForOrg(ctx, "o1", day0.AddDate(0, 0, -5), day0.AddDate(0, 0, -1))
	if err != nil {
		t.Fatalf("UptimeWindowsForOrg: %v", err)
	}
	if len(before) != 0 {
		t.Errorf("window before any data returned %d monitors, want 0", len(before))
	}
}

func TestUptimeDaysForMonitorFillsGaps(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	day0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	seedPings(t, s, "o1", "mon1", day0, 10, 0, 20)                 // day 0: 10 ok
	seedPings(t, s, "o1", "mon1", day0.AddDate(0, 0, 2), 4, 2, 20) // day 2: 2 ok 2 fail

	days, err := s.UptimeDaysForMonitor(ctx, "o1", "mon1", day0, day0.AddDate(0, 0, 3))
	if err != nil {
		t.Fatalf("UptimeDaysForMonitor: %v", err)
	}
	if len(days) != 4 {
		t.Fatalf("got %d days, want 4 (every day in the range, gaps included)", len(days))
	}
	if !days[0].Day.Equal(day0) || days[0].OKs != 10 {
		t.Errorf("day0 = %+v, want 10 oks on %v", days[0], day0)
	}
	if days[1].HasData() {
		t.Errorf("day1 had no probes, want HasData() false, got %+v", days[1])
	}
	if days[2].OKs != 2 || days[2].Fails != 2 || days[2].UptimePct() != 50 {
		t.Errorf("day2 = %+v, want 2/2 at 50%%", days[2])
	}
	if days[3].HasData() {
		t.Errorf("day3 had no probes, want HasData() false")
	}
}

// insertRawPing writes a ping_events row WITHOUT touching the rollup, standing
// in for rows that predate the rollup (backfill) or drifted from it (repair).
func insertRawPing(t *testing.T, db *DB, orgID, monitorID string, at time.Time, status string, ms int64) {
	t.Helper()
	_, err := db.SQL().ExecContext(context.Background(), `
        INSERT INTO ping_events (org_id, monitor_id, ts, status, duration_ms, source_ip, detail)
        VALUES (?, ?, ?, ?, ?, 'probe', '')`,
		orgID, monitorID, at.UTC().Format(timeFmt), status, ms)
	if err != nil {
		t.Fatalf("insert raw ping: %v", err)
	}
}

func TestRollupPingsBetweenBackfillsFromRaw(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	at := time.Date(2026, 10, 6, 8, 0, 0, 0, time.UTC)
	insertRawPing(t, db, "o1", "mon1", at, "ok", 30)                 // bucket 3 (<=50)
	insertRawPing(t, db, "o1", "mon1", at.Add(time.Minute), "ok", 7) // bucket 1 (<=10)
	insertRawPing(t, db, "o1", "mon1", at.Add(2*time.Minute), "fail", 9000)
	insertRawPing(t, db, "o1", "mon1", at.Add(3*time.Minute), "start", 0)
	insertRawPing(t, db, "o1", "mon1", at.AddDate(0, 0, 1), "ok", 9000) // overflow bucket 10

	if err := s.RollupPingsBetween(ctx, time.Time{}, at.AddDate(0, 0, 2)); err != nil {
		t.Fatalf("RollupPingsBetween: %v", err)
	}

	oks, fails, sumMS, maxMS, buckets := readRollup(t, db, "o1", "mon1", "2026-10-06")
	if oks != 2 || fails != 1 {
		t.Errorf("counts: oks=%d fails=%d, want 2/1 ('start' counted as neither)", oks, fails)
	}
	if sumMS != 37 || maxMS != 30 {
		t.Errorf("latency: sum=%d max=%d, want 37/30 (failed probe excluded)", sumMS, maxMS)
	}
	want := [domain.LatencyBucketCount]int64{}
	want[1] = 1
	want[3] = 1
	if buckets != want {
		t.Errorf("buckets = %v, want %v", buckets, want)
	}
	if _, _, _, _, b2 := readRollup(t, db, "o1", "mon1", "2026-10-07"); b2[domain.LatencyBucketCount-1] != 1 {
		t.Errorf("day2 overflow bucket = %v, want 1 in b10", b2)
	}
}

func TestRollupPingsBetweenIsIdempotentOverIncrementalWrites(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	day0 := time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC)
	// Written through RecordPing, so the rollup is already correct.
	seedPings(t, s, "o1", "mon1", day0, 50, 5, 120)
	before := [5]int64{}
	before[0], before[1], before[2], before[3], _ = readRollup(t, db, "o1", "mon1", "2026-10-06")

	// Recomputing must overwrite with the same numbers, not add to them.
	for i := 0; i < 2; i++ {
		if err := s.RollupPingsBetween(ctx, time.Time{}, day0.AddDate(0, 0, 1)); err != nil {
			t.Fatalf("RollupPingsBetween: %v", err)
		}
		oks, fails, sumMS, maxMS, _ := readRollup(t, db, "o1", "mon1", "2026-10-06")
		if oks != before[0] || fails != before[1] || sumMS != before[2] || maxMS != before[3] {
			t.Fatalf("run %d changed the row: got %d/%d/%d/%d, want %d/%d/%d/%d",
				i+1, oks, fails, sumMS, maxMS, before[0], before[1], before[2], before[3])
		}
	}
}

func TestHasPingRollupDistinguishesEmptyFromFilled(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	has, err := s.HasPingRollup(ctx, "o1")
	if err != nil || has {
		t.Fatalf("empty rollup: HasPingRollup = %v, %v; want false, nil", has, err)
	}

	at := time.Date(2026, 10, 6, 9, 0, 0, 0, time.UTC)
	if err := s.RecordPing(ctx, &domain.PingEvent{
		OrgID: "o1", MonitorID: "mon1", Timestamp: at, Status: "ok", DurationMS: 12,
	}); err != nil {
		t.Fatalf("RecordPing: %v", err)
	}

	if has, err := s.HasPingRollup(ctx, "o1"); err != nil || !has {
		t.Fatalf("after one ping: HasPingRollup = %v, %v; want true, nil", has, err)
	}
	// Another org's rows are not this org's evidence: o2 must still look empty,
	// or it would be skipped by a backfill it has never had.
	if has, err := s.HasPingRollup(ctx, "o2"); err != nil || has {
		t.Fatalf("other org: HasPingRollup = %v, %v; want false, nil", has, err)
	}
}

// "unknown" is the status a probe records when it measured nothing: our deploy
// cancelled it, our egress policy refused it, our own kind panicked. It must be
// in neither term of the availability fraction — the same as a probe that never
// ran at all — or we would be charging a service for our own faults.
func TestUnknownPingsAreExcludedFromAvailability(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	day := time.Date(2026, 10, 7, 9, 0, 0, 0, time.UTC)
	for i, status := range []string{"ok", "ok", "ok", "unknown", "unknown", "fail"} {
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: "o1", MonitorID: "mon1", Timestamp: day.Add(time.Duration(i) * time.Minute),
			Status: status, DurationMS: 40,
		}); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}

	oks, fails, sumMS, _, _ := readRollup(t, db, "o1", "mon1", "2026-10-07")
	if oks != 3 || fails != 1 {
		t.Errorf("counts = %d ok / %d fail, want 3/1 (the two unknowns are in neither)", oks, fails)
	}
	// 3 ok x 40ms: an unknown must not contribute latency either, or p95 would
	// describe probes that never reached the target.
	if sumMS != 120 {
		t.Errorf("sum_ms = %d, want 120 (successful probes only)", sumMS)
	}

	w, err := s.UptimeWindowsForOrg(ctx, "o1", day, day)
	if err != nil {
		t.Fatalf("UptimeWindowsForOrg: %v", err)
	}
	if got := w["mon1"].Samples(); got != 4 {
		t.Errorf("Samples() = %d, want 4 — unknown samples are not evidence either way", got)
	}
	if got := w["mon1"].UptimePct(); got != 75 {
		t.Errorf("UptimePct() = %v, want 75 (3 of 4 measured probes)", got)
	}

	// The repair path has to agree with the write path, including on this.
	if err := s.RollupPingsBetween(ctx, time.Time{}, day.AddDate(0, 0, 1)); err != nil {
		t.Fatalf("RollupPingsBetween: %v", err)
	}
	if oks, fails, sumMS, _, _ := readRollup(t, db, "o1", "mon1", "2026-10-07"); oks != 3 || fails != 1 || sumMS != 120 {
		t.Errorf("after recompute: %d ok / %d fail / sum %d, want 3/1/120", oks, fails, sumMS)
	}
}

// readExclusions reads the two exclusion counters for one rollup row.
func readExclusions(t *testing.T, db *DB, orgID, monitorID, day string) (unmeasured, maintenance int64) {
	t.Helper()
	err := db.SQL().QueryRowContext(context.Background(),
		`SELECT unmeasured, maintenance FROM ping_rollup_daily
         WHERE org_id = ? AND monitor_id = ? AND day = ?`,
		orgID, monitorID, day).Scan(&unmeasured, &maintenance)
	if err != nil {
		t.Fatalf("read exclusions %s/%s: %v", monitorID, day, err)
	}
	return unmeasured, maintenance
}

// A probe taken during declared maintenance keeps its true status but leaves
// the availability fraction alone — both ok and fail, because excluding only
// the failures would bias the figure upward.
func TestMaintenanceSamplesAreExcludedButCounted(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	day := time.Date(2026, 10, 7, 14, 0, 0, 0, time.UTC)
	events := []struct {
		status  string
		counted bool
	}{
		{"ok", true},
		{"ok", true},
		{"fail", true},
		{"fail", false}, // inside the deploy window
		{"ok", false},   // inside the deploy window
		{"unknown", true},
	}
	for i, e := range events {
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: "o1", MonitorID: "mon1", Timestamp: day.Add(time.Duration(i) * time.Minute),
			Status: e.status, DurationMS: 30, Excluded: !e.counted,
		}); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}

	oks, fails, _, _, _ := readRollup(t, db, "o1", "mon1", "2026-10-07")
	if oks != 2 || fails != 1 {
		t.Errorf("counts = %d ok / %d fail, want 2/1 (maintenance and unknown excluded)", oks, fails)
	}
	unmeasured, maintenance := readExclusions(t, db, "o1", "mon1", "2026-10-07")
	if unmeasured != 1 || maintenance != 2 {
		t.Errorf("exclusions = %d unmeasured / %d maintenance, want 1/2", unmeasured, maintenance)
	}

	w, _ := s.UptimeWindowsForOrg(ctx, "o1", day, day)
	if got := w["mon1"]; got.Samples() != 3 || got.Unmeasured != 1 || got.Maintenance != 2 {
		t.Errorf("window = %d samples / %d unmeasured / %d maintenance, want 3/1/2",
			got.Samples(), got.Unmeasured, got.Maintenance)
	}

	// The repair path must agree, or a recompute would quietly re-count
	// everything the live path excluded.
	if err := s.RollupPingsBetween(ctx, time.Time{}, day.AddDate(0, 0, 1)); err != nil {
		t.Fatalf("RollupPingsBetween: %v", err)
	}
	oks, fails, _, _, _ = readRollup(t, db, "o1", "mon1", "2026-10-07")
	unmeasured, maintenance = readExclusions(t, db, "o1", "mon1", "2026-10-07")
	if oks != 2 || fails != 1 || unmeasured != 1 || maintenance != 2 {
		t.Errorf("after recompute: %d/%d ok/fail, %d/%d unmeasured/maintenance; want 2/1/1/2",
			oks, fails, unmeasured, maintenance)
	}
}
