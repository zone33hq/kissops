// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// ErrProfilerUnavailable means storage profiling cannot run for this DB.
var ErrProfilerUnavailable = errors.New("storage profiler unavailable for this database")

// DBStatProfiler implements domain.StorageProfiler for SQLite using the dbstat
// virtual table.
//
// It holds its OWN read-only *sql.DB. The main pool is capped at one connection
// (db.go:37), and a dbstat scan walks every page — on the 3.9 GB test database
// that is roughly two minutes during which no other query could run. WAL mode
// permits concurrent readers, so a separate connection keeps the scan off the
// request path entirely.
type DBStatProfiler struct {
	db *sql.DB
}

// NewDBStatProfiler opens a read-only connection to the SQLite file at path.
// Returns ErrProfilerUnavailable for ":memory:", where a second connection
// would address a different (empty) database.
func NewDBStatProfiler(path string) (*DBStatProfiler, error) {
	if path == ":memory:" || path == "" {
		return nil, ErrProfilerUnavailable
	}
	conn, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open read-only profiler conn: %w", err)
	}
	// 2, not 1: ExplainQueryPlan (below) shares this pool with ProfileStorage,
	// and ProfileStorage's dbstat scan can run for ~2 minutes on the 3.9 GB
	// test database (see the struct comment above). A pool of 1 would let
	// that scan block an EXPLAIN click for its whole duration — the exact
	// failure mode this separate connection exists to avoid, just moved one
	// pool over. WAL mode is what makes two concurrent readers on this file
	// safe.
	conn.SetMaxOpenConns(2)
	return &DBStatProfiler{db: conn}, nil
}

func (p *DBStatProfiler) Close() error { return p.db.Close() }

// ProfileStorage returns live per-table bytes plus file-level totals.
//
// dbstat reports pages per btree; joining sqlite_master splits table btrees from
// index btrees and attributes each index to its owning table. Reclaimable bytes
// come from the freelist: pages the file still occupies but no longer uses.
func (p *DBStatProfiler) ProfileStorage(ctx context.Context) (*domain.StorageProfile, error) {
	prof := &domain.StorageProfile{
		Engine:     "sqlite",
		CapturedAt: time.Now().UTC(),
	}

	var pageSize, pageCount, freelist int64
	if err := p.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return nil, fmt.Errorf("page_size: %w", err)
	}
	if err := p.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		return nil, fmt.Errorf("page_count: %w", err)
	}
	if err := p.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freelist); err != nil {
		return nil, fmt.Errorf("freelist_count: %w", err)
	}
	prof.TotalBytes = pageCount * pageSize
	prof.ReclaimableBytes = freelist * pageSize

	rows, err := p.db.QueryContext(ctx, `
		SELECT m.tbl_name,
		       SUM(CASE WHEN m.type = 'table' THEN s.pgsize ELSE 0 END),
		       SUM(CASE WHEN m.type = 'index' THEN s.pgsize ELSE 0 END)
		  FROM dbstat s
		  JOIN sqlite_master m ON m.name = s.name
		 GROUP BY m.tbl_name
		 ORDER BY SUM(s.pgsize) DESC`)
	if err != nil {
		return nil, fmt.Errorf("dbstat scan: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var tp domain.TableProfile
		if err := rows.Scan(&tp.Table, &tp.DataBytes, &tp.IndexBytes); err != nil {
			return nil, fmt.Errorf("dbstat row: %w", err)
		}
		prof.Tables = append(prof.Tables, tp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Row counts are a second pass: dbstat's ncell counts btree cells, which is
	// not the row count for tables with overflow pages.
	for i := range prof.Tables {
		var n int64
		// Table names come from sqlite_master, not user input, so this isn't
		// injectable from a request — but that alone doesn't make bare
		// interpolation into the identifier safe: a name containing an
		// embedded double-quote would still break out of the quoted
		// identifier. Doubling it is the standard SQL-identifier escape.
		name := strings.ReplaceAll(prof.Tables[i].Table, `"`, `""`)
		q := fmt.Sprintf(`SELECT COUNT(*) FROM "%s"`, name) //nolint:gosec // G201: identifier from sqlite_master, quote-escaped above
		if err := p.db.QueryRowContext(ctx, q).Scan(&n); err != nil {
			// A virtual or shadow table may not be countable; leave it at 0
			// rather than failing the whole scan.
			continue
		}
		prof.Tables[i].RowCount = n
	}
	return prof, nil
}

// ExplainQueryPlan returns SQLite's plan for query, one line per step.
//
// It runs on the profiler's read-only connection, never the main pool: the
// main pool is capped at one connection (db.go:37), and holding it for an
// ad-hoc plan would block every other request — the failure mode that made
// login hang during the 2026-07-28 disk-full incident.
//
// Parameters are left unbound. SQLite plans without values, which is exactly
// right for the index-usage question this answers, though a plan can differ
// for value-dependent cases; the UI says so.
//
// Only a single statement is accepted, starting with SELECT or WITH. A WITH
// prefix is not by itself a read-only guarantee — "WITH cte AS (...) DELETE
// FROM ..." and the UPDATE/INSERT equivalents are all valid SQLite — so
// accepting it depends on the two guards below, not on WITH implying
// read-only: (1) EXPLAIN QUERY PLAN never executes the statement it wraps,
// whatever that statement's terminal clause is, and (2) the single-statement
// restriction, which is the real guard against the actual exploit this
// function has to worry about. modernc.org/sqlite's driver falls back to
// looping over every ';'-separated statement in a multi-statement string and
// executing each with step(), and the rows handed back to the caller come
// from whichever statement last yields SQLITE_ROW — not necessarily the
// first. The "EXPLAIN QUERY PLAN " prefix this function adds only wraps the
// *first* statement in that string; a second statement after an embedded ';'
// has no EXPLAIN wrapper of its own and executes for real, so its rows — not
// a plan — are what rows.Scan below would read. Rejecting any embedded ';'
// before touching the database closes that gap. mode=ro on this connection is
// defence in depth against a stacked write, not the primary guard — it does
// nothing at all against a stacked read.
func (p *DBStatProfiler) ExplainQueryPlan(ctx context.Context, query string) ([]string, error) {
	if err := ExplainGuard(query); err != nil {
		return nil, err
	}
	q := strings.TrimSpace(query)
	if p.db == nil {
		return nil, ErrProfilerUnavailable
	}

	rows, err := p.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q)
	if err != nil {
		return nil, fmt.Errorf("explain: %w", err)
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			return nil, fmt.Errorf("explain scan: %w", err)
		}
		out = append(out, detail)
	}
	return out, rows.Err()
}

var _ domain.StorageProfiler = (*DBStatProfiler)(nil)
