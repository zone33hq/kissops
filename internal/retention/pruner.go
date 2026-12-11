// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package retention

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

type PolicySource interface {
	GetRetentionPolicy(ctx context.Context, orgID domain.OrgID) (*domain.RetentionPolicy, error)
}

type OrgSource interface {
	ListOrgIDs(ctx context.Context) ([]domain.OrgID, error)
}

// SessionSource deletes expired login sessions. Optional: nil skips it.
type SessionSource interface {
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)
}

// PruneGuard lowers log cutoffs to what the archive has copied. Nil means no
// guard, which is the pre-archive behaviour.
type PruneGuard interface {
	Floors(ctx context.Context, orgID domain.OrgID, pol domain.RetentionPolicy, now time.Time) (map[string]time.Time, error)
}

type Pruner struct {
	store    domain.Pruner
	policies PolicySource
	orgs     OrgSource
	period   time.Duration
	now      func() time.Time
	guard    PruneGuard
	sessions SessionSource
}

func New(store domain.Pruner, policies PolicySource, orgs OrgSource, period time.Duration) *Pruner {
	return &Pruner{store: store, policies: policies, orgs: orgs, period: period, now: time.Now}
}

// WithGuard installs the archive floor guard.
func (p *Pruner) WithGuard(g PruneGuard) *Pruner {
	p.guard = g
	return p
}

// WithSessions makes each tick also delete expired login sessions.
func (p *Pruner) WithSessions(s SessionSource) *Pruner {
	p.sessions = s
	return p
}

func (p *Pruner) Run(ctx context.Context) {
	first := time.NewTimer(60 * time.Second)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
		p.Tick(ctx, p.now())
	}
	tick := time.NewTicker(p.period)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.Tick(ctx, p.now())
		}
	}
}

// Tick runs one daily pass in two phases (R6/R12): phase A reads every org's
// policy (and archive floors), phase B deletes. Between them, if every
// policy read succeeded, whole day-partitions past every org's retention are
// dropped in one call — cheaper than the row-by-row delete that still runs
// after it for whatever a partition boundary doesn't cover. Exported so the
// apptest fixture can drive retention without the 60s first-run timer.
func (p *Pruner) Tick(ctx context.Context, now time.Time) {
	// start, lastErr, orgsFailed, total, dropped and orgIDs are declared up
	// front — not just where each is first assigned — because the deferred
	// beat below closes over them, and a defer cannot see variables declared
	// after it runs. The prune loop has an early return (ListOrgIDs
	// failing) as well as its normal end, and a beat that only ran at the
	// bottom of this function would silently never fire on that path.
	start := time.Now()
	var lastErr error
	var orgsFailed int
	var total int64
	var dropped int
	var orgIDs []domain.OrgID
	// compactFailed is its own field, not just lastErr: a failed compaction
	// (SQLite: no space handed back, WAL never truncated) is a different
	// remedy from a failed delete, and the maintenance alert names it.
	var compactFailed int64
	defer func() {
		selfstat.Beat("pruner", lastErr, map[string]int64{
			"rows_pruned":        total,
			"partitions_dropped": int64(dropped),
			"duration_ms":        time.Since(start).Milliseconds(),
			"orgs":               int64(len(orgIDs)),
			"orgs_failed":        int64(orgsFailed),
			"period_ms":          p.period.Milliseconds(),
			"compact_failed":     compactFailed,
		})
	}()

	// Unscoped by design — instance-wide: enumerating orgs, the partition
	// drop and the compaction pass all run without a tenant, because none of
	// them belongs to one. The per-org policy read and prune, between them,
	// are scoped, one org at a time.
	var err error
	orgIDs, err = p.orgs.ListOrgIDs(tenant.AsSystem(ctx))
	if err != nil {
		slog.Error("retention: list orgs failed", "err", err)
		lastErr = err
		return
	}

	// Phase A: read every org's policy and (if a guard is set) its floors.
	// pols collects only the orgs whose policy WAS read. policyFailed covers
	// two outcomes, both of which fail the partition drop closed for the
	// whole pass (recorded spec deviation / global fail-closed rule):
	//   - an actual read error, or
	//   - (nil, nil): no policy row configured yet. The per-org Prune below
	//     still skips that org's data exactly as before — but the drop is
	//     instance-wide, shared by every org's rows, and a ceiling computed
	//     from only the OTHER orgs could drop a day this org's own (unknown)
	//     policy would have required keeping.
	// Either way the rest of phase A keeps going: every org whose policy WAS
	// read still gets pruned in phase B.
	var pols []domain.RetentionPolicy
	policyFailed := false
	for _, orgID := range orgIDs {
		pol, err := p.policies.GetRetentionPolicy(tenant.With(ctx, orgID), orgID)
		if err != nil {
			slog.Error("retention: policy read failed", "org", orgID, "err", err)
			lastErr = err
			policyFailed = true
			orgsFailed++
			continue
		}
		if pol == nil {
			slog.Warn("retention: org has no retention policy, holding partition drop this pass", "org", orgID)
			lastErr = fmt.Errorf("retention: org %s has no retention policy", orgID)
			policyFailed = true
			orgsFailed++
			continue
		}
		// GetRetentionPolicy is the only source of the policy, and it stamps
		// OrgID — but Prune rejects an empty one, so make the boundary explicit
		// here rather than trusting the store's read path.
		pol.OrgID = orgID
		if p.guard != nil {
			floors, err := p.guard.Floors(tenant.With(ctx, orgID), orgID, *pol, now)
			if err != nil {
				// Fail closed on the logs only: holding every log category is
				// safe whatever the archive state, and errors, metrics and the
				// rest still get pruned/dropped — skipping the whole org let one
				// slow archive query grow every table.
				slog.Warn("retention: archive floors lookup failed, holding log categories this pass", "org", orgID, "err", err)
				lastErr = err
				floors = domain.HoldLogs()
			}
			pol.ArchiveFloors = floors
		}
		pols = append(pols, *pol)
	}

	if !policyFailed && len(pols) > 0 {
		n, err := p.store.DropExpiredPartitions(tenant.AsSystem(ctx), Ceilings(pols), Holds(floorsOf(pols)), now)
		if err != nil {
			slog.Error("retention: partition drop failed", "err", err)
			lastErr = err
			// The pass continues to the deletes: a drop failure (e.g. one
			// locked partition) must not stop the row-by-row prune beneath it.
		}
		dropped = n
		if dropped > 0 {
			log.Printf("retention: dropped %d partitions", dropped)
		}
	}

	// Phase B: delete per org, from the same policies phase A already read.
	for _, pol := range pols {
		n, err := p.store.Prune(tenant.With(ctx, pol.OrgID), pol, now)
		if err != nil {
			slog.Error("retention: prune failed", "org", pol.OrgID, "err", err)
			lastErr = err
			orgsFailed++
			continue
		}
		total += n
	}
	// Instance-wide maintenance runs once, after every org — not once per org.
	n, err := p.store.Compact(tenant.AsSystem(ctx), now)
	if err != nil {
		slog.Error("retention: compact failed", "err", err)
		lastErr = err
		compactFailed = 1
	}
	total += n
	if p.sessions != nil {
		if n, err := p.sessions.DeleteExpiredSessions(tenant.AsSystem(ctx), now); err != nil {
			slog.Error("retention: expired-session cleanup failed", "err", err)
			lastErr = err
		} else {
			total += n
		}
		// Expired magic links and stale invitations: optional, so a
		// SessionSource that has none (the test fakes) is still enough.
		if links, ok := p.sessions.(interface {
			DeleteExpiredLinks(ctx context.Context, now time.Time) (int64, error)
		}); ok {
			if n, err := links.DeleteExpiredLinks(tenant.AsSystem(ctx), now); err != nil {
				slog.Error("retention: expired-link cleanup failed", "err", err)
				lastErr = err
			} else {
				total += n
			}
		}
	}
	if total > 0 {
		log.Printf("retention: pruned %d rows across %d orgs", total, len(orgIDs))
	}
}

// floorsOf extracts each policy's ArchiveFloors, in the same order, for
// Holds to reduce across every org phase A read this pass.
func floorsOf(pols []domain.RetentionPolicy) []map[string]time.Time {
	out := make([]map[string]time.Time, len(pols))
	for i, p := range pols {
		out[i] = p.ArchiveFloors
	}
	return out
}
