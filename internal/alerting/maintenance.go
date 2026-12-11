// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// MaintenanceWatch turns this process's maintenance heartbeats into the
// maintenance_stalled alert.
//
// Self-hosted, the alert opens in the org: a self-hosted install is single-org
// (GuardCreateOrg), so its owner is the operator. On SaaS a stalled pruner is
// ours, not a customer's, so no org is ever paged: the stall is logged at
// Error instead, once per change, and KISSOPS_SELF_DSN carries it to the
// instance that watches this one.
type MaintenanceWatch struct {
	SaaS bool
	// Beats and Started default to the process's own (selfstat); tests set them.
	Beats   func() []selfstat.BeatRecord
	Started time.Time

	mu     sync.Mutex
	logged string // the stall set last logged on SaaS, as "signal,signal"
}

func (w *MaintenanceWatch) stalls(now time.Time) []selfstat.Stall {
	beats, started := w.Beats, w.Started
	if beats == nil {
		beats = selfstat.Beats
	}
	if started.IsZero() {
		started = selfstat.StartedAt()
	}
	return selfstat.Stalls(beats(), started, now)
}

// logChange logs the SaaS stall set when it differs from the last one logged:
// the evaluator calls every trigger once per org per tick, and one line per
// change is what an operator (and the self-DSN rate limit) wants.
func (w *MaintenanceWatch) logChange(stalls []selfstat.Stall) {
	var names []string
	for _, s := range stalls {
		names = append(names, s.Signal)
	}
	key := strings.Join(names, ",")
	w.mu.Lock()
	changed := key != w.logged
	w.logged = key
	w.mu.Unlock()
	if !changed {
		return
	}
	for _, s := range stalls {
		slog.Error("maintenance stalled", "signal", s.Signal, "summary", s.Summary)
	}
	if len(stalls) == 0 {
		slog.Info("maintenance: every job is running again")
	}
}

var maintenanceTitles = map[string]string{
	"pruner":     "Retention is not deleting old data",
	"compact":    "Database compaction failed",
	"partitions": "Partition upkeep failed",
	"uptime":     "Uptime checks are running late",
}

// MaintenanceStalled pages, self-hosted, for each maintenance job that is not
// doing its work. One alert per job, resolved when its next pass is healthy.
func MaintenanceStalled(_ context.Context, d *TriggerDeps, _ domain.OrgID, now time.Time) []TriggerFiring {
	if d == nil || d.Maintenance == nil {
		return nil
	}
	stalls := d.Maintenance.stalls(now)
	if d.Maintenance.SaaS {
		d.Maintenance.logChange(stalls)
		return nil
	}
	out := make([]TriggerFiring, 0, len(stalls))
	for _, s := range stalls {
		title := maintenanceTitles[s.Signal]
		if title == "" {
			title = "Maintenance stalled: " + s.Signal
		}
		out = append(out, TriggerFiring{
			DedupKey:    "maintenance:" + s.Signal,
			Severity:    domain.SeverityError,
			Title:       title,
			Summary:     s.Summary + " See Settings → Instance → Health.",
			TriggerKind: "maintenance_stalled",
		})
	}
	return out
}
