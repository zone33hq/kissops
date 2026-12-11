// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"reflect"
	"testing"
	"time"
)

// TestDefaultSaaSMatchesSelfHosted pins O11: a self-served SaaS org gets the
// same defaults as a bootstrapped self-hosted org, identical for now.
//
// reflect.DeepEqual rather than != : RetentionPolicy carries ArchiveFloors
// (map[string]time.Time), and a struct with a map field is not comparable
// with == — the compiler rejects it regardless of the map's runtime value.
func TestDefaultSaaSMatchesSelfHosted(t *testing.T) {
	now := time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC)
	got := DefaultSaaS("org_x", now)
	want := DefaultSelfHosted("org_x", now)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DefaultSaaS = %+v, want %+v", got, want)
	}
}

// TestDefaultSelfHostedPingsDaysIsSeven pins the 2026-10-07 retention change:
// ping_rollup_daily now carries the 90-day
// SLA figure, so raw ping_events only needs to cover the 24h sparkline, the
// 3-sample damping rule and LastPing — all look back hours, not weeks. 14 was
// the pre-rollup default; migration 0055 moves existing installs forward.
func TestDefaultSelfHostedPingsDaysIsSeven(t *testing.T) {
	p := DefaultSelfHosted("org_x", time.Now())
	if p.PingsDays != 7 {
		t.Fatalf("DefaultSelfHosted.PingsDays = %d, want 7", p.PingsDays)
	}
}

// TestOtherLogDaysIsTheLongestOfTheThreeCategories: the uncategorised "other"
// bucket must outlive every named category, since rows of any category can
// land there — it uses the longest of App/Access/Audit.
func TestOtherLogDaysIsTheLongestOfTheThreeCategories(t *testing.T) {
	p := RetentionPolicy{AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30}
	if got := p.OtherLogDays(); got != 30 {
		t.Fatalf("OtherLogDays = %d, want 30 (the longest of the three)", got)
	}
}

// TestOtherLogDaysIsForeverWhenAnyCategoryIsForever: a policy that disables
// any one category (0 days, "keep forever") must also keep "other" forever —
// otherwise an org that opted to keep audit logs forever would still see its
// uncategorised logs silently deleted.
func TestOtherLogDaysIsForeverWhenAnyCategoryIsForever(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		app, access, audit, wantOther int
	}{
		{"app forever", 0, 3, 30, 0},
		{"access forever", 7, 0, 30, 0},
		{"audit forever", 7, 3, 0, 0},
		{"none forever", 7, 3, 30, 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := RetentionPolicy{AppLogDays: tc.app, AccessLogDays: tc.access, AuditLogDays: tc.audit}
			if got := p.OtherLogDays(); got != tc.wantOther {
				t.Fatalf("OtherLogDays() = %d, want %d", got, tc.wantOther)
			}
		})
	}
}
