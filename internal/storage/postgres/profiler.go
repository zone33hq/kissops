// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// StorageProfiler is the Postgres domain.StorageProfiler behind /usage.
// Sizes come from the catalog
// functions, rows from the statistics collector's estimate, so a scan costs
// milliseconds whatever the volume, unlike SQLite's dbstat pass.
type StorageProfiler struct {
	db *sqlstore.DB
}

func NewStorageProfiler(db *sqlstore.DB) *StorageProfiler { return &StorageProfiler{db: db} }

// ProfileStorage folds every partition (day partitions, and the logs
// category partitions above them) into its top-level table, so /usage lists
// "logs" once rather than a few hundred day tables. Reclaimable is the share
// of each table held by dead tuples: space vacuum will reuse, the Postgres
// counterpart of SQLite's freelist.
func (p *StorageProfiler) ProfileStorage(ctx context.Context) (*domain.StorageProfile, error) {
	prof := &domain.StorageProfile{Engine: "postgres", CapturedAt: time.Now().UTC()}
	// Unscoped by design — instance-wide: catalog sizes, no tenant rows.
	conn := p.db.Sys()
	if err := conn.QueryRowContext(ctx, `SELECT pg_database_size(current_database())`).Scan(&prof.TotalBytes); err != nil {
		return nil, fmt.Errorf("pg_database_size: %w", err)
	}
	rows, err := conn.QueryContext(ctx, `
		WITH RECURSIVE tree AS (
		  SELECT c.oid, c.relname::text AS top
		    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		   WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') AND NOT c.relispartition
		  UNION ALL
		  SELECT i.inhrelid, t.top FROM pg_inherits i JOIN tree t ON i.inhparent = t.oid
		)
		SELECT t.top,
		       SUM(pg_table_size(t.oid))::bigint,
		       SUM(pg_indexes_size(t.oid))::bigint,
		       SUM(COALESCE(s.n_live_tup, 0))::bigint,
		       SUM(CASE WHEN COALESCE(s.n_live_tup, 0) + COALESCE(s.n_dead_tup, 0) = 0 THEN 0
		                ELSE pg_table_size(t.oid) * s.n_dead_tup / (s.n_live_tup + s.n_dead_tup) END)::bigint
		  FROM tree t LEFT JOIN pg_stat_user_tables s ON s.relid = t.oid
		 GROUP BY t.top
		 ORDER BY SUM(pg_total_relation_size(t.oid)) DESC`)
	if err != nil {
		return nil, fmt.Errorf("table sizes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var tp domain.TableProfile
		var dead int64
		if err := rows.Scan(&tp.Table, &tp.DataBytes, &tp.IndexBytes, &tp.RowCount, &dead); err != nil {
			return nil, fmt.Errorf("table sizes row: %w", err)
		}
		prof.Tables = append(prof.Tables, tp)
		prof.ReclaimableBytes += dead
	}
	return prof, rows.Err()
}
