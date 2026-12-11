// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestDBStatProfilerReportsTablesAndIndexes(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "profile.db")

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// Enough rows that the table spans several pages.
	if _, err := db.SQL().ExecContext(ctx, `
		CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT);
		CREATE INDEX idx_probe_payload ON probe(payload);
	`); err != nil {
		t.Fatalf("create probe: %v", err)
	}
	for i := 0; i < 500; i++ {
		if _, err := db.SQL().ExecContext(ctx,
			`INSERT INTO probe(payload) VALUES (?)`,
			"padding-value-to-take-up-space-0123456789"); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	p, err := NewDBStatProfiler(path)
	if err != nil {
		t.Fatalf("NewDBStatProfiler: %v", err)
	}
	t.Cleanup(func() { p.Close() })

	prof, err := p.ProfileStorage(ctx)
	if err != nil {
		t.Fatalf("ProfileStorage: %v", err)
	}
	if prof.Engine != "sqlite" {
		t.Errorf("Engine = %q, want sqlite", prof.Engine)
	}
	if prof.TotalBytes <= 0 {
		t.Errorf("TotalBytes = %d, want > 0", prof.TotalBytes)
	}

	var probe *domain.TableProfile
	for i := range prof.Tables {
		if prof.Tables[i].Table == "probe" {
			probe = &prof.Tables[i]
		}
	}
	if probe == nil {
		t.Fatalf("probe table missing from %d profiled tables", len(prof.Tables))
	}
	if probe.RowCount != 500 {
		t.Errorf("RowCount = %d, want 500", probe.RowCount)
	}
	if probe.DataBytes <= 0 {
		t.Errorf("DataBytes = %d, want > 0", probe.DataBytes)
	}
	if probe.IndexBytes <= 0 {
		t.Errorf("IndexBytes = %d, want > 0 (idx_probe_payload)", probe.IndexBytes)
	}
}

// TestDBStatProfilerRowCountEscapesQuotedTableNames guards the hardening from
// the final whole-branch review: the row-count query interpolates the table
// name into `SELECT COUNT(*) FROM "<name>"` without doubling an embedded
// double-quote. Names come only from sqlite_master today (no live exploit),
// but a name containing one would still break the query and silently leave
// RowCount at 0 (the code treats an uncountable/erroring table as fine to
// skip). This proves a name with an embedded quote is still counted.
func TestDBStatProfilerRowCountEscapesQuotedTableNames(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "profile.db")

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// A doubled quote inside a quoted identifier is SQLite's escape for a
	// literal double-quote in the name itself: this table's real name is
	// `weird"table`.
	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE "weird""table" (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create table with quoted name: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO "weird""table"(id) VALUES (1), (2), (3)`); err != nil {
		t.Fatalf("insert: %v", err)
	}

	p, err := NewDBStatProfiler(path)
	if err != nil {
		t.Fatalf("NewDBStatProfiler: %v", err)
	}
	t.Cleanup(func() { p.Close() })

	prof, err := p.ProfileStorage(ctx)
	if err != nil {
		t.Fatalf("ProfileStorage: %v", err)
	}

	var got *domain.TableProfile
	for i := range prof.Tables {
		if prof.Tables[i].Table == `weird"table` {
			got = &prof.Tables[i]
		}
	}
	if got == nil {
		t.Fatalf("table named weird\"table missing from %d profiled tables", len(prof.Tables))
	}
	if got.RowCount != 3 {
		t.Errorf("RowCount = %d, want 3 — unescaped quoting breaks the COUNT(*) query, and the code silently treats a query error as 0 rows", got.RowCount)
	}
}

func TestDBStatProfilerRejectsMemory(t *testing.T) {
	if _, err := NewDBStatProfiler(":memory:"); err == nil {
		t.Fatal("NewDBStatProfiler(\":memory:\") = nil error, want ErrProfilerUnavailable")
	}
}

// The fixture's db is nil (same reasoning as
// TestExplainQueryPlanRejectsStackedStatements below), so a bare `err == nil`
// check here is vacuous: with the SELECT/WITH guard removed, every one of
// these inputs falls through to the `p.db == nil` branch, which
// unconditionally returns ErrProfilerUnavailable — a non-nil error that
// would satisfy `err == nil` for a reason that has nothing to do with the
// SELECT rule. So this asserts the *specific* rejection reason instead: the
// error must not be ErrProfilerUnavailable, and its text must name the
// SELECT rule. (Mutation-tested: deleting the SELECT/WITH prefix guard in
// dbstat.go made this test fail as expected.)
func TestExplainQueryPlanRejectsNonSelect(t *testing.T) {
	p := &DBStatProfiler{}
	for _, q := range []string{
		"DELETE FROM logs",
		"UPDATE logs SET body = ''",
		"DROP TABLE logs",
		"",
	} {
		_, err := p.ExplainQueryPlan(context.Background(), q)
		if err == nil {
			t.Errorf("ExplainQueryPlan(%q) succeeded, want a rejection", q)
			continue
		}
		if errors.Is(err, ErrProfilerUnavailable) {
			t.Errorf("ExplainQueryPlan(%q) fell through to the nil-db branch (%v); want the SELECT/WITH check to reject it before that", q, err)
		}
		if !strings.Contains(err.Error(), "SELECT") {
			t.Errorf("ExplainQueryPlan(%q) error = %q, want it to name the SELECT rule", q, err.Error())
		}
	}
}

// TestExplainQueryPlanRejectsStackedStatements guards against a
// modernc.org/sqlite driver quirk: QueryContext falls back to executing every
// ';'-separated statement in a multi-statement string, and hands back rows
// from whichever statement last yields SQLITE_ROW — not necessarily the
// first. "EXPLAIN QUERY PLAN " only wraps the first statement in the string
// this function builds, so a second statement after an embedded ';' has no
// EXPLAIN wrapper and executes for real. A leading "SELECT" prefix alone does
// not catch this — "SELECT 1; SELECT secret FROM other_table" starts with
// SELECT and would otherwise pass, planning the first statement while
// silently executing (and returning rows from) the second.
//
// The fixture's db is nil (same as TestExplainQueryPlanRejectsNonSelect), so
// this proves rejection happens before any database access — but that fixture
// also means a bare `err == nil` check is vacuous: with the stacked-statement
// guard removed, both inputs below still start with "SELECT", clear the
// prefix check, and fall through to `p.db == nil`, which unconditionally
// returns ErrProfilerUnavailable — a non-nil error that would satisfy
// `err == nil` for a reason that has nothing to do with statement stacking.
// So this asserts the *specific* rejection reason instead: the error must not
// be ErrProfilerUnavailable, and its text must name the single-statement
// rule. (Mutation-tested: deleting the stacked-statement check in
// dbstat.go made this test fail as expected.)
func TestExplainQueryPlanRejectsStackedStatements(t *testing.T) {
	p := &DBStatProfiler{}
	for _, q := range []string{
		"SELECT 1; SELECT 2",
		"SELECT 1; DROP TABLE logs",
	} {
		_, err := p.ExplainQueryPlan(context.Background(), q)
		if err == nil {
			t.Errorf("ExplainQueryPlan(%q) succeeded, want a rejection of the stacked statement", q)
			continue
		}
		if errors.Is(err, ErrProfilerUnavailable) {
			t.Errorf("ExplainQueryPlan(%q) fell through to the nil-db branch (%v); want the stacked-statement check to reject it before that", q, err)
		}
		if !strings.Contains(err.Error(), "single statement") {
			t.Errorf("ExplainQueryPlan(%q) error = %q, want it to name the single-statement rule", q, err.Error())
		}
	}
}
