// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import "context"

func dbCollectors() []Collector {
	return []Collector{
		{Name: "migrations.json", Fn: collectMigrations},
		{Name: "schema.json", Fn: collectSchema},
		{Name: "storage.json", Fn: collectStorage},
	}
}

// skipped is returned by a collector that has nothing to do. It is not a
// failure: degraded mode — no database, no persisted profile — is an
// expected state, and recording it as a failure would bury the real ones.
type skipped struct{}

func (skipped) Error() string { return "collector skipped: no database" }

func collectMigrations(ctx context.Context, d Deps) ([]byte, error) {
	if d.DB == nil {
		return nil, skipped{}
	}
	st, err := d.DB.MigrationState(ctx)
	if err != nil {
		return nil, err
	}
	return jsonFile(st)
}

// collectSchema reports per-table row counts and footprint from the profile
// the scanner already persisted — the same numbers /usage shows.
//
// It reads the stored row rather than scanning, because a live dbstat scan
// takes about two minutes on a large database and a bundle is generated on a
// box that is usually already struggling. age_seconds is carried so a reader
// can tell how stale the picture is; a bundle from an instance whose scanner
// has never run reports no schema section at all, which is itself a finding.
func collectSchema(ctx context.Context, d Deps) ([]byte, error) {
	if d.Profiles == nil {
		return nil, skipped{}
	}
	prof, err := d.Profiles.LatestStorageProfile(ctx)
	if err != nil {
		return nil, err
	}
	if prof == nil {
		return nil, skipped{}
	}
	return jsonFile(map[string]any{
		"engine":            prof.Engine,
		"captured_at":       prof.CapturedAt,
		"age_seconds":       int64(d.now().Sub(prof.CapturedAt).Seconds()),
		"total_bytes":       prof.TotalBytes,
		"reclaimable_bytes": prof.ReclaimableBytes,
		"tables":            prof.Tables,
	})
}

// collectStorage reports engine health: pool statistics on both engines, and
// on SQLite the pragmas behind the stalls that look like hangs.
func collectStorage(ctx context.Context, d Deps) ([]byte, error) {
	if d.DB == nil {
		return nil, skipped{}
	}
	raw := d.DB.Raw()
	stats := raw.Stats()
	out := map[string]any{
		"dialect":            d.DB.Dialect().Name(),
		"open_connections":   stats.OpenConnections,
		"in_use":             stats.InUse,
		"idle":               stats.Idle,
		"wait_count":         stats.WaitCount,
		"wait_duration_ms":   stats.WaitDuration.Milliseconds(),
		"max_open_conns":     stats.MaxOpenConnections,
		"max_idle_closed":    stats.MaxIdleClosed,
		"max_lifetime_close": stats.MaxLifetimeClosed,
	}
	if d.Dialect == "sqlite" {
		for _, pragma := range []string{"journal_mode", "busy_timeout", "synchronous",
			"page_count", "freelist_count", "wal_autocheckpoint"} {
			var v any
			if err := raw.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&v); err == nil {
				out["pragma_"+pragma] = v
			}
		}
		if d.SkipIntegrityCheck {
			out["integrity_check_skipped"] = true
		} else {
			var integrity string
			if err := raw.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err == nil {
				out["integrity_check"] = integrity
			}
		}
	}
	return jsonFile(out)
}
