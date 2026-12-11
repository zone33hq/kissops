// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"log"
	"log/slog"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// PingRollupBackfiller is the narrow store subset BackfillPingRollups needs.
type PingRollupBackfiller interface {
	HasPingRollup(ctx context.Context, orgID domain.OrgID) (bool, error)
	RollupPingsBetween(ctx context.Context, since, before time.Time) error
	UptimeWindowsForOrg(ctx context.Context, orgID domain.OrgID, since, until time.Time) (map[domain.PingMonitorID]domain.UptimeWindow, error)
}

// BackfillPingRollups fills the daily uptime rollup from whatever raw
// ping_events an org still has, for every org whose rollup is empty.
//
// This is the upgrade path. ping_rollup_daily arrives empty in migration 0051,
// while RecordPing only ever adds to it from the next probe onward — so without
// this, the 90-day figure on an existing instance would start from zero and
// ignore the two weeks of history sitting right there in ping_events.
//
// It runs at boot rather than as an admin command because of SQLite: the server
// holds the one connection, so a second process (`kissops rollup-pings`) loses a
// lock race it cannot win while the server is up. In-process, there is no race.
// The CLI flag stays for repair with the server stopped.
//
// Bounded by "rollup is empty": one indexed lookup per org per boot, and the
// scan of ping_events happens only on the boot that follows the upgrade. An org
// whose rollup already has rows is skipped, so a restart loop cannot turn this
// into a repeated full scan.
//
// Failures are logged, never fatal: an instance must still serve if a backfill
// of historical numbers fails, and `kissops rollup-pings` can repair it later.
func BackfillPingRollups(ctx context.Context, meta domain.MetaStore, events PingRollupBackfiller) {
	if meta == nil || events == nil {
		return
	}
	// Unscoped by design — instance-wide: enumerating the tenants is what
	// decides which tenants there are to back-fill. Each org's work below is
	// scoped to that org, because the recompute groups by org_id and under
	// row-level security an unscoped statement would match nothing.
	orgIDs, err := meta.ListOrgIDs(tenant.AsSystem(ctx))
	if err != nil {
		slog.Error("ping rollup backfill: list orgs failed, backfill skipped", "err", err)
		return
	}
	now := time.Now().UTC()
	var filled, skipped int
	for _, orgID := range orgIDs {
		orgCtx := tenant.With(ctx, orgID)
		has, err := events.HasPingRollup(orgCtx, orgID)
		if err != nil {
			slog.Error("ping rollup backfill: rollup check failed", "org", orgID, "err", err)
			continue
		}
		if has {
			skipped++
			continue
		}
		if err := events.RollupPingsBetween(orgCtx, time.Time{}, now.AddDate(0, 0, 1)); err != nil {
			slog.Error("ping rollup backfill: rollup failed", "org", orgID, "err", err)
			continue
		}
		windows, err := events.UptimeWindowsForOrg(orgCtx, orgID, now.AddDate(0, 0, -399), now)
		if err != nil {
			slog.Error("ping rollup backfill: read back failed", "org", orgID, "err", err)
			continue
		}
		var samples int64
		for _, w := range windows {
			samples += w.Samples()
		}
		filled++
		log.Printf("ping rollup backfill: org %s: %d monitors, %d samples", orgID, len(windows), samples)
	}
	// One summary line always, even when there was nothing to do: "already
	// filled" is the state an operator wants confirmed after an upgrade, and
	// per-org silence is indistinguishable from the backfill never running.
	// A line per org would be a thousand lines a boot on the SaaS; this is one.
	log.Printf("ping rollup backfill: %d orgs, %d filled, %d already had one", len(orgIDs), filled, skipped)
}
