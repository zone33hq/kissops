// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package retention

import (
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// ceilingAcc tracks one partitioned parent's running ceiling across every
// org read this pass: the max of every org's day count for that field,
// except that a single org specifying 0 or less ("keep forever", the same
// convention sqlstore's cut() uses) permanently zeros the parent for the
// whole pass. Zero always wins, however large a later org's own count is —
// R7 would otherwise let one org's short retention win a race against
// another org's "never drop this" and drop a day that org still needs.
type ceilingAcc struct {
	val    int
	zeroed bool
}

func (c *ceilingAcc) add(days int) {
	if c.zeroed {
		return
	}
	if days <= 0 {
		c.zeroed = true
		c.val = 0
		return
	}
	if days > c.val {
		c.val = days
	}
}

// Ceilings computes DropExpiredPartitions's ceilings map (R7) from every
// readable org's retention policy: for each partitioned parent, the max
// retention window across every org, but 0 (never drop) the moment any org
// specifies 0 for that field. The nine keys are exactly partitionParents in
// internal/storage/postgres/drop.go.
//
// logs_other carries no category of its own — stray rows of any category can
// land there — so its ceiling must outlive every one of the three named log
// categories: an org's own contribution is domain.RetentionPolicy.OtherLogDays
// (the same rule both backends' Prune use), then the usual
// max-across-orgs/zero-wins rule applies on top.
//
// No policies at all returns an empty map, which DropExpiredPartitions reads
// as "no ceiling configured for any parent: drop nothing."
func Ceilings(pols []domain.RetentionPolicy) map[string]int {
	if len(pols) == 0 {
		return map[string]int{}
	}

	acc := map[string]*ceilingAcc{
		"error_events":       {},
		"transaction_events": {},
		"system_metrics":     {},
		"hardware_checks":    {},
		"ping_events":        {},
		"logs_app":           {},
		"logs_access":        {},
		"logs_audit":         {},
		"logs_other":         {},
	}

	for _, p := range pols {
		acc["error_events"].add(p.ErrorsDays)
		acc["transaction_events"].add(p.TransactionsRawDays)
		acc["system_metrics"].add(p.MetricsDays)
		acc["hardware_checks"].add(p.MetricsDays)
		acc["ping_events"].add(p.PingsDays)
		acc["logs_app"].add(p.AppLogDays)
		acc["logs_access"].add(p.AccessLogDays)
		acc["logs_audit"].add(p.AuditLogDays)
		acc["logs_other"].add(p.OtherLogDays())
	}

	out := make(map[string]int, len(acc))
	for parent, c := range acc {
		out[parent] = c.val
	}
	return out
}

// Holds computes DropExpiredPartitions's holds map (R8) from every readable
// org's archive floors this pass: the earliest floor per log category across
// orgs, because a day must stay until the slowest org's archive has copied
// it. domain.HoldAll is defined as earlier than any stored row, so "earliest
// wins" already implements "a HoldAll anywhere wins" without a special case.
// A category absent from every org's floors is absent from the result —
// DropExpiredPartitions treats an absent category as unheld, same as today.
func Holds(floors []map[string]time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, f := range floors {
		for cat, t := range f {
			cur, ok := out[cat]
			if !ok || t.Before(cur) {
				out[cat] = t
			}
		}
	}
	return out
}
