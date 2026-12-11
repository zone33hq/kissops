// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

type RetentionPolicy struct {
	OrgID                  OrgID
	ErrorsDays             int
	MetricsDays            int
	PingsDays              int
	HotLogDays             int // kept for SaaS hot/cold split; self-hosted ignores
	ColdLogDays            int
	AppLogDays             int // self-hosted default 7
	AccessLogDays          int // self-hosted default 3
	AuditLogDays           int // self-hosted default 30
	TransactionsRawDays    int // raw transaction_events retention; default 2
	TransactionsRollupDays int // transaction_rollup_hourly retention; default 30
	// PingRollupDays is how long ping_rollup_daily rows are kept; default 400,
	// a year and a quarter, so a 90-day or quarterly SLA figure is always
	// complete. Raw ping_events are pruned far sooner (PingsDays), which is
	// exactly why the rollup outlives them.
	PingRollupDays int
	// AgentAuditDays is how long agent_audit rows are kept: 15 or 30, default
	// 30. Read it through AgentAuditRetentionDays.
	AgentAuditDays int
	// ArchiveFloors, when set by the retention worker, caps how far each log
	// category may be pruned: rows at or after the floor are kept because the
	// archive has not copied them yet. Category -> earliest deletable ts.
	// Not persisted; computed per pass.
	ArchiveFloors map[string]time.Time
	UpdatedAt     time.Time
}

// HoldAll is an archive floor earlier than any stored row: floorCut lowers
// the cutoff to it, so the category deletes nothing this pass.
var HoldAll = time.Unix(0, 0).UTC()

// HoldLogs is the floor map that holds every log category. The pruner uses it
// when the archive guard itself fails: it cannot know which categories are
// archived, so it keeps all three and still prunes everything else.
func HoldLogs() map[string]time.Time {
	return map[string]time.Time{"app": HoldAll, "access": HoldAll, "audit": HoldAll}
}

// DefaultSelfHosted returns the retention policy applied to a freshly bootstrapped self-hosted org.
func DefaultSelfHosted(orgID OrgID, now time.Time) RetentionPolicy {
	return RetentionPolicy{
		OrgID:                  orgID,
		ErrorsDays:             14,
		MetricsDays:            14,
		PingsDays:              7,
		HotLogDays:             14,
		ColdLogDays:            0,
		AppLogDays:             7,
		AccessLogDays:          3,
		AuditLogDays:           30,
		TransactionsRawDays:    2,
		TransactionsRollupDays: 30,
		PingRollupDays:         400,
		AgentAuditDays:         30,
		UpdatedAt:              now,
	}
}

// DefaultSaaS returns the retention policy applied to a newly self-served
// SaaS org (O11). Identical to DefaultSelfHosted for now — plan-based
// defaults belong to the billing spec — kept as its own name so the two can
// diverge later without a call-site hunt.
func DefaultSaaS(orgID OrgID, now time.Time) RetentionPolicy {
	return DefaultSelfHosted(orgID, now)
}

// OtherLogDays is the retention window for the uncategorised ("other") log
// bucket — rows filed under any category other than app/access/audit, which
// can land there regardless of which categories exist. It must outlive every
// named category, so it is the longest of the three (AppLogDays,
// AccessLogDays, AuditLogDays) — unless any one of them is 0 ("keep
// forever"), in which case "other" is kept forever too: an org that opted to
// keep audit logs forever must not see its uncategorised logs silently
// deleted underneath that choice.
//
// Shared by both backends' Prune (sqlstore and postgres) and by
// internal/retention's partition-drop ceiling, which used to each compute
// this rule separately.
func (p RetentionPolicy) OtherLogDays() int {
	if p.AppLogDays <= 0 || p.AccessLogDays <= 0 || p.AuditLogDays <= 0 {
		return 0
	}
	return max(p.AppLogDays, p.AccessLogDays, p.AuditLogDays)
}

// AgentAuditRetentionDays returns 15 when the policy says 15 and 30 for
// anything else. The audit log holds copies of what agents received, so an
// unset or out-of-range value must mean the default, never "keep forever".
func (p RetentionPolicy) AgentAuditRetentionDays() int {
	if p.AgentAuditDays == 15 {
		return 15
	}
	return 30
}
