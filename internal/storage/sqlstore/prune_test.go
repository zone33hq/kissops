// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

func TestPruneByCategory(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	s := NewEventStore(db)
	// Prune now enumerates org_1's projects (orgProjectIDs) to run each
	// per-project job, so the project must actually exist — unlike the old
	// org-only WHERE, which never looked at the projects table.
	createOrgAndProject(t, meta, "o1", "p1")

	now := time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC)
	_ = s.IngestLogs(ctx, []domain.LogEvent{
		{OrgID: "o1", ProjectID: "p1", Category: "app", Timestamp: now.Add(-30 * 24 * time.Hour), Raw: []byte("old app")},
		{OrgID: "o1", ProjectID: "p1", Category: "app", Timestamp: now.Add(-1 * 24 * time.Hour), Raw: []byte("fresh app")},
		{OrgID: "o1", ProjectID: "p1", Category: "access", Timestamp: now.Add(-5 * 24 * time.Hour), Raw: []byte("old access")},
		{OrgID: "o1", ProjectID: "p1", Category: "access", Timestamp: now.Add(-1 * 24 * time.Hour), Raw: []byte("fresh access")},
		{OrgID: "o1", ProjectID: "p1", Category: "audit", Timestamp: now.Add(-29 * 24 * time.Hour), Raw: []byte("audit nearly stale")},
	})

	policy := domain.RetentionPolicy{
		OrgID:         "o1",
		AppLogDays:    7,
		AccessLogDays: 3,
		AuditLogDays:  30,
		ErrorsDays:    14,
		PingsDays:     14,
	}
	n, err := s.Prune(ctx, policy, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n < 2 {
		t.Fatalf("expected >=2 pruned got %d", n)
	}

	got, _ := s.SearchLogs(ctx, domain.LogQuery{OrgID: "o1", ProjectID: "p1", Limit: 50})
	var (
		app, access, audit int
	)
	for _, e := range got {
		switch e.Category {
		case "app":
			app++
		case "access":
			access++
		case "audit":
			audit++
		}
	}
	if app != 1 || access != 1 || audit != 1 {
		t.Fatalf("after prune: app=%d access=%d audit=%d (want 1/1/1)", app, access, audit)
	}
}

// TestPrune_RollsUpTransactionsBeforeDelete asserts that raw transaction rows
// older than TransactionsRawDays survive into the rollup table even after
// Prune deletes them. This is the contract the Endpoints page relies on for
// its 7d-ago avg-latency comparison.
func TestPrune_RollsUpTransactionsBeforeDelete(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// One raw row dated 3 days ago — past the 2-day raw retention.
	old := now.Add(-3 * 24 * time.Hour)
	if err := es.IngestTransaction(ctx, mkTxEvent("t_old", "GET /a", 200, 120, old)); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	n, err := es.Prune(ctx, domain.RetentionPolicy{
		OrgID:                  "org_1",
		TransactionsRawDays:    2,
		TransactionsRollupDays: 30,
	}, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n == 0 {
		t.Fatalf("expected at least one row pruned")
	}

	// Raw row must be gone.
	var rawCount int
	if err := es.db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM transaction_events WHERE id = ?`, "t_old").Scan(&rawCount); err != nil {
		t.Fatalf("raw count: %v", err)
	}
	if rawCount != 0 {
		t.Fatalf("raw row not pruned: count=%d", rawCount)
	}

	// Rollup row must exist for the same name+method.
	var rollupHits int
	if err := es.db.SQL().QueryRowContext(ctx,
		`SELECT COALESCE(SUM(hits), 0) FROM transaction_rollup_hourly WHERE name = ? AND method = ?`,
		"GET /a", "GET").Scan(&rollupHits); err != nil {
		t.Fatalf("rollup count: %v", err)
	}
	if rollupHits != 1 {
		t.Fatalf("expected 1 rolled-up hit, got %d", rollupHits)
	}

	// Idempotency at the prune level: running again does not change anything.
	if _, err := es.Prune(ctx, domain.RetentionPolicy{
		OrgID:                  "org_1",
		TransactionsRawDays:    2,
		TransactionsRollupDays: 30,
	}, now); err != nil {
		t.Fatalf("Prune 2nd: %v", err)
	}
	var rollupHits2 int
	if err := es.db.SQL().QueryRowContext(ctx,
		`SELECT COALESCE(SUM(hits), 0) FROM transaction_rollup_hourly WHERE name = ? AND method = ?`,
		"GET /a", "GET").Scan(&rollupHits2); err != nil {
		t.Fatalf("rollup count 2: %v", err)
	}
	if rollupHits2 != rollupHits {
		t.Fatalf("rollup not stable after second prune: %d -> %d", rollupHits, rollupHits2)
	}
}

// TestPrune_DeletesRawAndRollupTransactions is the regression guard for the
// unbounded-table bug. Before the retention columns existed, both of these
// deletes were skipped on every run because the loaded policy carried 0 for
// TransactionsRawDays and cut(0) means "disabled".
func TestPrune_DeletesRawAndRollupTransactions(t *testing.T) {
	es, _ := newTestEventStore(t)
	ctx := context.Background()

	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	rows := []*domain.TransactionEvent{
		mkTxEvent("keep", "GET /x", 200, 100, now.Add(-1*time.Hour)),
		mkTxEvent("stale", "GET /x", 200, 100, now.Add(-5*24*time.Hour)),
	}
	for _, e := range rows {
		if err := es.IngestTransaction(ctx, e); err != nil {
			t.Fatalf("ingest %s: %v", e.ID, err)
		}
	}
	if err := es.RollupTransactionsBefore(ctx, now); err != nil {
		t.Fatalf("rollup: %v", err)
	}

	policy := domain.DefaultSelfHosted("org_1", now) // raw 2d, rollup 30d
	if _, err := es.Prune(ctx, policy, now); err != nil {
		t.Fatalf("prune: %v", err)
	}

	var raw int
	if err := es.db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM transaction_events`).Scan(&raw); err != nil {
		t.Fatalf("count raw: %v", err)
	}
	if raw != 1 {
		t.Fatalf("raw rows after prune = %d, want 1 (the 5-day-old row must go)", raw)
	}

	// The rollup must survive — it is what the "Δ vs 7d" column reads.
	var rollup int
	if err := es.db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM transaction_rollup_hourly`).Scan(&rollup); err != nil {
		t.Fatalf("count rollup: %v", err)
	}
	if rollup != 2 {
		t.Fatalf("rollup rows after prune = %d, want 2", rollup)
	}
}

// --- helpers for the tenant-scoping and chunking tests below ---
//
// error_events carries a FOREIGN KEY to error_groups(org_id, project_id,
// group_key), which in turn references orgs(id) and projects(id) ON DELETE
// CASCADE, and the test DB runs with PRAGMA foreign_keys=1 (see Open). So,
// unlike logs or ping_events, an org must exist via MetaStore before any
// error_events row can be inserted for it.

// errEventSeq gives every seeded error event a unique id across a test binary
// run. Tests in this file never run in parallel, but atomic keeps it correct
// regardless.
var errEventSeq int64

func createOrgAndProject(t *testing.T, meta *MetaStore, org domain.OrgID, proj domain.ProjectID) {
	t.Helper()
	ctx := context.Background()
	if err := meta.CreateOrg(ctx, &domain.Org{ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateOrg %s: %v", org, err)
	}
	if err := meta.CreateProject(ctx, &domain.Project{ID: proj, OrgID: org, Slug: string(proj), Name: string(proj), CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateProject %s: %v", proj, err)
	}
}

// insertErrorEvent seeds one error_events row for org/proj at ts. The group
// key is per-org so events from different orgs never collide on the
// (org_id, project_id, group_key) primary key of error_groups.
func insertErrorEvent(t *testing.T, es *EventStore, org domain.OrgID, proj domain.ProjectID, ts time.Time) {
	t.Helper()
	id := fmt.Sprintf("evt_%s_%d", org, atomic.AddInt64(&errEventSeq, 1))
	e := &domain.ErrorEvent{
		ID:        id,
		OrgID:     org,
		ProjectID: proj,
		GroupKey:  "g_" + string(org),
		Timestamp: ts,
		Level:     "error",
		Platform:  "python",
		Message:   "boom",
		ExcType:   "KeyError",
		ExcValue:  "boom",
		StackTrace: []domain.StackFrame{
			{Function: "handle", Filename: "shop/views.py", Lineno: 42},
		},
	}
	if err := es.IngestError(context.Background(), e); err != nil {
		t.Fatalf("IngestError: %v", err)
	}
}

func countErrorEvents(t *testing.T, es *EventStore, org domain.OrgID) int {
	t.Helper()
	var n int
	if err := es.db.SQL().QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM error_events WHERE org_id = ?`, string(org)).Scan(&n); err != nil {
		t.Fatalf("count error_events: %v", err)
	}
	return n
}

// insertRawLog writes one logs row with category exactly as given, bypassing
// IngestLogs's normalizer (which folds anything that isn't app/access/audit
// into "app" — see logs.go). The "other"/uncategorised bucket the prune's
// logs_other job targets can only exist in the table through a path like
// this one today: rows written before the normalizer existed, or ingested by
// a future category IngestLogs doesn't yet recognise. Postgres's
// logs_other partition is the forward-looking case this guards (spec R7).
func insertRawLog(t *testing.T, es *EventStore, org domain.OrgID, proj domain.ProjectID, category string, ts time.Time, raw string) {
	t.Helper()
	if _, err := es.db.SQL().ExecContext(context.Background(),
		`INSERT INTO logs (org_id, project_id, category, ts, level, source, raw) VALUES (?, ?, ?, ?, 'info', '', ?)`,
		string(org), string(proj), category, ts.UTC().Format(timeFmt), []byte(raw),
	); err != nil {
		t.Fatalf("insertRawLog: %v", err)
	}
}

func countPingEvents(t *testing.T, es *EventStore, org domain.OrgID) int {
	t.Helper()
	var n int
	if err := es.db.SQL().QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM ping_events WHERE org_id = ?`, string(org)).Scan(&n); err != nil {
		t.Fatalf("count ping_events: %v", err)
	}
	return n
}

// TestPruneScopesToOneOrgAndItsCutoffs is the regression guard the doc
// comment on Prune describes: every DELETE it issues must carry an org_id
// predicate, and the caller's policy applies to that one org only. It covers
// two independent tables (errors, pings) so a fix that scopes one job but not
// another still fails here.
func TestPruneScopesToOneOrgAndItsCutoffs(t *testing.T) {
	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)
	createOrgAndProject(t, meta, "org_a", "pa")
	createOrgAndProject(t, meta, "org_b", "pb")

	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	seedErrors := func(org domain.OrgID, proj domain.ProjectID, age time.Duration, n int) {
		for i := 0; i < n; i++ {
			insertErrorEvent(t, es, org, proj, now.Add(-age))
		}
	}
	seedPings := func(org domain.OrgID, age time.Duration, n int) {
		for i := 0; i < n; i++ {
			if err := es.RecordPing(context.Background(), &domain.PingEvent{
				OrgID: org, MonitorID: "mon1", Timestamp: now.Add(-age), Status: "ok",
			}); err != nil {
				t.Fatalf("RecordPing: %v", err)
			}
		}
	}

	seedErrors("org_a", "pa", 40*24*time.Hour, 3) // expired for a 30-day errors policy
	seedErrors("org_a", "pa", 1*24*time.Hour, 2)  // fresh
	seedErrors("org_b", "pb", 40*24*time.Hour, 4) // other tenant, same age — must survive org_a's pass

	seedPings("org_a", 20*24*time.Hour, 5) // expired for a 14-day pings policy
	seedPings("org_a", 1*time.Hour, 2)     // fresh
	seedPings("org_b", 20*24*time.Hour, 6) // other tenant, same age

	pol := domain.RetentionPolicy{OrgID: "org_a", ErrorsDays: 30, PingsDays: 14}
	n, err := es.Prune(tenant.With(context.Background(), "org_a"), pol, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 8 { // 3 expired errors + 5 expired pings
		t.Fatalf("pruned %d rows, want 8", n)
	}

	if got := countErrorEvents(t, es, "org_a"); got != 2 {
		t.Errorf("org_a has %d error events, want 2 fresh ones", got)
	}
	if got := countErrorEvents(t, es, "org_b"); got != 4 {
		t.Errorf("org_b lost error rows: %d, want 4", got)
	}
	if got := countPingEvents(t, es, "org_a"); got != 2 {
		t.Errorf("org_a has %d ping events, want 2 fresh ones", got)
	}
	if got := countPingEvents(t, es, "org_b"); got != 6 {
		t.Errorf("org_b lost ping rows: %d, want 6", got)
	}
}

// TestPruneRequiresOrg is the direct test of the guard at the top of Prune:
// a policy without an OrgID must error rather than silently apply its day
// counts instance-wide (the bug the doc comment on Prune describes).
func TestPruneRequiresOrg(t *testing.T) {
	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)
	createOrgAndProject(t, meta, "org_a", "pa")

	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	insertErrorEvent(t, es, "org_a", "pa", now.Add(-40*24*time.Hour))

	_, err := es.Prune(tenant.AsSystem(context.Background()), domain.RetentionPolicy{ErrorsDays: 1}, now)
	if err == nil {
		t.Fatal("prune without OrgID must error")
	}
	if got := countErrorEvents(t, es, "org_a"); got != 1 {
		t.Errorf("prune without org deleted rows: %d left, want 1", got)
	}
}

// TestPruneChunksToCompletion pins deleteChunked's loop termination
// independently of the production chunk size: with pruneChunkSize shrunk to
// 2, seeding 7 expired rows forces 4 batches (2,2,2,1), so a loop that stops
// after the first batch or double-counts the short last batch fails here.
//
// n==7 and 0 rows left afterward can't by themselves distinguish a bounded
// loop from a single unbounded DELETE — both produce that same outcome. So
// this also asserts (a) the statement the dialect actually builds carries
// the shrunk LIMIT, and (b) deleteChunked really executes it four times, via
// the pruneChunkExecuted test hook — an implementation that ignores
// pruneChunkSize and deletes everything in one statement executes once, not
// four times, and would fail this even though n and the leftover count are
// both still right.
func TestPruneChunksToCompletion(t *testing.T) {
	old := pruneChunkSize
	pruneChunkSize = 2
	t.Cleanup(func() { pruneChunkSize = old })

	stmt := SQLiteDialect{}.ChunkedDelete("error_events", "org_id = ? AND ts < ?", pruneChunkSize)
	if !strings.Contains(stmt, "LIMIT 2") {
		t.Fatalf("ChunkedDelete statement = %q, want it to carry LIMIT 2", stmt)
	}

	var execs int
	pruneChunkExecuted = func() { execs++ }
	t.Cleanup(func() { pruneChunkExecuted = nil })

	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)
	createOrgAndProject(t, meta, "org_a", "pa")

	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 7; i++ {
		insertErrorEvent(t, es, "org_a", "pa", now.Add(-40*24*time.Hour))
	}

	n, err := es.Prune(tenant.With(context.Background(), "org_a"), domain.RetentionPolicy{OrgID: "org_a", ErrorsDays: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 7 {
		t.Fatalf("pruned %d rows, want 7", n)
	}
	if got := countErrorEvents(t, es, "org_a"); got != 0 {
		t.Fatalf("%d error rows left, want 0", got)
	}
	if execs != 4 { // 2 + 2 + 2 + 1
		t.Fatalf("deleteChunked executed %d DELETE statements, want 4 (2,2,2,1) — the chunk bound is not being applied", execs)
	}
}

func TestPruneDeletesOldPingRollupDays(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	// One probe 500 days ago, one 10 days ago. Raw rows for both are long past
	// PingsDays; only the rollup decides what survives here.
	for _, ago := range []int{500, 10} {
		if err := s.RecordPing(ctx, &domain.PingEvent{
			OrgID: "o1", MonitorID: "mon1", Timestamp: now.AddDate(0, 0, -ago),
			Status: "ok", DurationMS: 20,
		}); err != nil {
			t.Fatalf("RecordPing: %v", err)
		}
	}

	policy := domain.RetentionPolicy{OrgID: "o1", PingsDays: 14, PingRollupDays: 400}
	if _, err := s.Prune(ctx, policy, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	days, err := s.UptimeDaysForMonitor(ctx, "o1", "mon1", now.AddDate(0, 0, -600), now)
	if err != nil {
		t.Fatalf("UptimeDaysForMonitor: %v", err)
	}
	var withData []string
	for _, d := range days {
		if d.HasData() {
			withData = append(withData, d.Day.Format("2006-01-02"))
		}
	}
	want := now.AddDate(0, 0, -10).Format("2006-01-02")
	if len(withData) != 1 || withData[0] != want {
		t.Errorf("rollup days left = %v, want only %s (500d old row past PingRollupDays)", withData, want)
	}
}

func TestPruneKeepsPingRollupWhenRetentionIsZero(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	s := NewEventStore(db)

	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	if err := s.RecordPing(ctx, &domain.PingEvent{
		OrgID: "o1", MonitorID: "mon1", Timestamp: now.AddDate(0, 0, -900),
		Status: "ok", DurationMS: 20,
	}); err != nil {
		t.Fatalf("RecordPing: %v", err)
	}
	// 0 means "disabled" everywhere else in this policy; it must not be read as
	// "delete everything".
	if _, err := s.Prune(ctx, domain.RetentionPolicy{OrgID: "o1", PingRollupDays: 0}, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	days, _ := s.UptimeDaysForMonitor(ctx, "o1", "mon1", now.AddDate(0, 0, -901), now)
	for _, d := range days {
		if d.HasData() {
			return
		}
	}
	t.Error("PingRollupDays=0 deleted rollup rows, want them kept")
}

// TestPrunePerProjectAcrossTablesAndOrgs is the correctness guard for the
// per-project split: it covers two projects under the pruned org (so a
// one-project-only implementation can't fake it) across logs(app),
// error_events and system_metrics, plus a second org that must come out
// untouched. Project A seeds 3 old + 2 fresh rows per table, project B seeds
// 1 old + 1 fresh, org_2 seeds 1 old row per table.
func TestPrunePerProjectAcrossTablesAndOrgs(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)

	createOrgAndProject(t, meta, "org_1", "proj_a")
	if err := meta.CreateProject(ctx, &domain.Project{ID: "proj_b", OrgID: "org_1", Slug: "proj_b", Name: "proj_b", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateProject proj_b: %v", err)
	}
	createOrgAndProject(t, meta, "org_2", "proj_c")

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	old := now.Add(-40 * 24 * time.Hour)
	fresh := now.Add(-1 * time.Hour)

	if err := es.IngestLogs(ctx, []domain.LogEvent{
		{OrgID: "org_1", ProjectID: "proj_a", Category: "app", Timestamp: old, Raw: []byte("a-old-1")},
		{OrgID: "org_1", ProjectID: "proj_a", Category: "app", Timestamp: old, Raw: []byte("a-old-2")},
		{OrgID: "org_1", ProjectID: "proj_a", Category: "app", Timestamp: old, Raw: []byte("a-old-3")},
		{OrgID: "org_1", ProjectID: "proj_a", Category: "app", Timestamp: fresh, Raw: []byte("a-new-1")},
		{OrgID: "org_1", ProjectID: "proj_a", Category: "app", Timestamp: fresh, Raw: []byte("a-new-2")},
		{OrgID: "org_1", ProjectID: "proj_b", Category: "app", Timestamp: old, Raw: []byte("b-old-1")},
		{OrgID: "org_1", ProjectID: "proj_b", Category: "app", Timestamp: fresh, Raw: []byte("b-new-1")},
		{OrgID: "org_2", ProjectID: "proj_c", Category: "app", Timestamp: old, Raw: []byte("c-old-1")},
	}); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}

	insertErrorEvent(t, es, "org_1", "proj_a", old)
	insertErrorEvent(t, es, "org_1", "proj_a", old)
	insertErrorEvent(t, es, "org_1", "proj_a", old)
	insertErrorEvent(t, es, "org_1", "proj_a", fresh)
	insertErrorEvent(t, es, "org_1", "proj_a", fresh)
	insertErrorEvent(t, es, "org_1", "proj_b", old)
	insertErrorEvent(t, es, "org_1", "proj_b", fresh)
	insertErrorEvent(t, es, "org_2", "proj_c", old)

	mkMetric := func(org domain.OrgID, proj domain.ProjectID, ts time.Time, agent string) domain.SystemMetric {
		return domain.SystemMetric{OrgID: org, ProjectID: proj, AgentID: agent, Timestamp: ts}
	}
	if err := es.IngestMetrics(ctx, []domain.SystemMetric{
		mkMetric("org_1", "proj_a", old, "m1"),
		mkMetric("org_1", "proj_a", old, "m2"),
		mkMetric("org_1", "proj_a", old, "m3"),
		mkMetric("org_1", "proj_a", fresh, "m4"),
		mkMetric("org_1", "proj_a", fresh, "m5"),
		mkMetric("org_1", "proj_b", old, "m6"),
		mkMetric("org_1", "proj_b", fresh, "m7"),
		mkMetric("org_2", "proj_c", old, "m8"),
	}); err != nil {
		t.Fatalf("IngestMetrics: %v", err)
	}

	pol := domain.RetentionPolicy{OrgID: "org_1", AppLogDays: 30, ErrorsDays: 30, MetricsDays: 30}
	n, err := es.Prune(tenant.With(ctx, "org_1"), pol, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != 12 { // (3+1) logs + (3+1) errors + (3+1) metrics
		t.Fatalf("pruned %d rows, want 12", n)
	}

	count := func(table, org string) int {
		t.Helper()
		var c int
		if err := es.db.SQL().QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE org_id = ?", org).Scan(&c); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return c
	}
	if got := count("logs", "org_1"); got != 3 { // a-new x2 + b-new x1
		t.Errorf("org_1 logs left = %d, want 3", got)
	}
	if got := count("logs", "org_2"); got != 1 {
		t.Errorf("org_2 logs lost: %d, want 1", got)
	}
	if got := countErrorEvents(t, es, "org_1"); got != 3 {
		t.Errorf("org_1 errors left = %d, want 3", got)
	}
	if got := countErrorEvents(t, es, "org_2"); got != 1 {
		t.Errorf("org_2 errors lost: %d, want 1", got)
	}
	if got := count("system_metrics", "org_1"); got != 3 {
		t.Errorf("org_1 metrics left = %d, want 3", got)
	}
	if got := count("system_metrics", "org_2"); got != 1 {
		t.Errorf("org_2 metrics lost: %d, want 1", got)
	}
}

// TestPruneOrgWithNoProjectsIsNoop is review focus 5: orgProjectIDs returning
// an empty list must not error out of Prune, and nothing to prune means 0,
// not a crash or a skipped non-perProject job.
func TestPruneOrgWithNoProjectsIsNoop(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)
	if err := meta.CreateOrg(ctx, &domain.Org{ID: "org_empty", Name: "empty", Plan: "self_hosted", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}

	now := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	pol := domain.DefaultSelfHosted("org_empty", now)
	n, err := es.Prune(ctx, pol, now)
	if err != nil {
		t.Fatalf("Prune on a project-less org: %v", err)
	}
	if n != 0 {
		t.Fatalf("pruned %d rows for an org with no projects, want 0", n)
	}
}

// TestPruneDeletesOldUncategorisedLogs is spec R7 / the "other" category
// trap: a log row whose category is none of app/access/audit was never
// pruned before this job existed. It must go once it is older than the
// *oldest* of the three category cutoffs (so it never outlives the data it
// rode in alongside), and survive while it's younger than that even if it's
// already older than the shortest individual category.
func TestPruneDeletesOldUncategorisedLogs(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)
	createOrgAndProject(t, meta, "org_1", "p_1")

	now := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	pol := domain.RetentionPolicy{OrgID: "org_1", AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30}
	olderThanMax := now.Add(-31 * 24 * time.Hour)     // older than max(7,3,30)=30 -> deleted
	betweenAppAndMax := now.Add(-10 * 24 * time.Hour) // older than AppLogDays(7), younger than max(30) -> stays

	insertRawLog(t, es, "org_1", "p_1", "custom", olderThanMax, "old custom")
	insertRawLog(t, es, "org_1", "p_1", "custom", betweenAppAndMax, "mid custom")

	n, err := es.Prune(ctx, pol, now)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned %d rows, want 1 (only the row older than max(App,Access,Audit))", n)
	}

	got, err := es.SearchLogs(ctx, domain.LogQuery{OrgID: "org_1", ProjectID: "p_1", Limit: 50})
	if err != nil {
		t.Fatalf("SearchLogs: %v", err)
	}
	if len(got) != 1 || got[0].Category != "custom" || !bytes.Equal(got[0].Raw, []byte("mid custom")) {
		t.Fatalf("after prune got %+v, want exactly the 'mid custom' row surviving", got)
	}
}

// TestPruneKeepsUncategorisedLogsForeverWhenAnyCategoryDaysIsZero is the
// zero-means-never-prune trap applied to the "other" bucket: if the caller
// disabled pruning for ANY of app/access/audit (0 days), the uncategorised
// job must also be disabled — it must not fall back to treating a 0 as "no
// floor" and start deleting "other" rows nothing else is protecting.
func TestPruneKeepsUncategorisedLogsForeverWhenAnyCategoryDaysIsZero(t *testing.T) {
	ctx := context.Background()
	meta, db := newTestStore(t)
	defer db.Close()
	es := NewEventStore(db)
	createOrgAndProject(t, meta, "org_1", "p_1")

	now := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	// AuditLogDays=0 ("keep audit forever") must also keep "other" forever.
	pol := domain.RetentionPolicy{OrgID: "org_1", AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 0}
	veryOld := now.Add(-900 * 24 * time.Hour)

	insertRawLog(t, es, "org_1", "p_1", "custom", veryOld, "ancient custom")

	if _, err := es.Prune(ctx, pol, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	got, err := es.SearchLogs(ctx, domain.LogQuery{OrgID: "org_1", ProjectID: "p_1", Limit: 50})
	if err != nil {
		t.Fatalf("SearchLogs: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("AuditLogDays=0 deleted the 'other' row, want it kept: got %+v", got)
	}
}
