// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// TestAlertDedupIsPerProject is internal/storage/sqlstore's case of the same
// name on Postgres, as the role row-level security binds: a dedup key is
// matched within its project — two projects, and an alert with no project,
// each hold an open alert of the same key at once, bump only their own, and
// resolve only their own. It is also what proves migration 0043's index lets
// the second project's insert through.
func TestAlertDedupIsPerProject(t *testing.T) {
	stores, _ := newEnforcedStores(t)
	now := time.Now().UTC().Truncate(time.Second)
	const org = domain.OrgID("org_dedup")
	if err := stores.Meta.CreateOrg(tenant.AsSystem(context.Background()), &domain.Org{
		ID: org, Name: string(org), Plan: "self_hosted", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	ctx := tenant.With(context.Background(), org)
	m := stores.Meta

	open := func(id domain.AlertID, project domain.ProjectID) *domain.OpenAlertResult {
		t.Helper()
		res, err := m.OpenAlert(ctx, &domain.Alert{
			ID: id, OrgID: org, ProjectID: project, Source: domain.AlertSourceIngest,
			Severity: domain.SeverityError, Title: "db down", DedupKey: "db-down",
			OpenedAt: now, LastFiredAt: now, PolicyID: "ep_default",
		})
		if err != nil {
			t.Fatalf("OpenAlert %s (project %q): %v", id, project, err)
		}
		return res
	}
	get := func(id domain.AlertID) *domain.Alert {
		t.Helper()
		a, err := m.GetAlert(ctx, org, id)
		if err != nil {
			t.Fatalf("GetAlert %s: %v", id, err)
		}
		return a
	}

	for _, c := range []struct {
		id      domain.AlertID
		project domain.ProjectID
		want    domain.AlertID // the alert the call opens or bumps
		opened  bool
	}{
		{"al_p1", "p1", "al_p1", true},
		{"al_p2", "p2", "al_p2", true},
		{"al_none", "", "al_none", true},
		{"al_p1_again", "p1", "al_p1", false},
		{"al_none_again", "", "al_none", false},
	} {
		if res := open(c.id, c.project); res.Opened != c.opened || res.Alert.ID != c.want {
			t.Errorf("OpenAlert %s (project %q): Opened=%v, alert %s; want Opened=%v, alert %s", c.id, c.project, res.Opened, res.Alert.ID, c.opened, c.want)
		}
	}
	for id, want := range map[domain.AlertID]int64{"al_p1": 2, "al_p2": 1, "al_none": 2} {
		if got := get(id).FiredCount; got != want {
			t.Errorf("%s fired %d times, want %d", id, got, want)
		}
	}

	for project, want := range map[domain.ProjectID]domain.AlertID{"p1": "al_p1", "p2": "al_p2", "": "al_none"} {
		if got, err := m.LookupOpenAlertByDedup(ctx, org, project, "db-down"); err != nil || got.ID != want {
			t.Errorf("LookupOpenAlertByDedup(project %q) = %+v, %v; want %s", project, got, err, want)
		}
	}
	if got, err := m.LookupOpenAlertByDedup(ctx, org, "p3", "db-down"); got != nil || !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("LookupOpenAlertByDedup(project p3) = %+v, %v; want ErrNotFound", got, err)
	}

	for _, project := range []domain.ProjectID{"p3", "p1", ""} {
		if err := m.ResolveAlertByDedupKey(ctx, org, project, "db-down", now, "external"); err != nil {
			t.Fatalf("ResolveAlertByDedupKey(project %q): %v", project, err)
		}
	}
	for id, resolved := range map[domain.AlertID]bool{"al_p1": true, "al_p2": false, "al_none": true} {
		if got := get(id).Status == domain.AlertStatusResolved; got != resolved {
			t.Errorf("%s resolved = %v, want %v", id, got, resolved)
		}
	}
}
