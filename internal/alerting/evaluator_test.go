// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeAlertMeta struct {
	mu        sync.Mutex
	open      map[string]*domain.Alert // keyed by dedup_key
	resolved  []resolvedRow
	orgIDs    []domain.OrgID
	listOpenN int

	// resolvePolicyErr, when set, is what ResolvePolicyForOpen returns.
	resolvePolicyErr error
	// resolvePolicyID, when non-empty, is the policy id ResolvePolicyForOpen
	// returns on success. Empty means the fixed "ep_default" (back-compat for
	// existing tests that don't care which id comes back).
	resolvePolicyID domain.EscalationPolicyID
	// resolvePolicyCalls records every ResolvePolicyForOpen invocation so a
	// test can assert the routing key a trigger set actually reached the
	// lookup (Task 7's decision-table coverage).
	resolvePolicyCalls []resolvePolicyCall
	// openedLog records the dedup key of every FRESH OpenAlert (Opened==true)
	// call, in order — lets a test tell "reopened after resolve" apart from
	// "bumped an already-open alert" without inspecting the map alone.
	openedLog []string
	// openCalls records every OpenAlert call, fresh or bump, as it was made —
	// what reached the store, whatever this map-by-dedup-key fake did with it.
	openCalls []domain.Alert
}

type resolvePolicyCall struct {
	orgID      domain.OrgID
	projectID  domain.ProjectID
	routingKey *domain.RoutingKeyID
}

type resolvedRow struct {
	projectID domain.ProjectID
	dedupKey  string
	reason    string
}

func (f *fakeAlertMeta) OpenAlert(_ context.Context, a *domain.Alert) (*domain.OpenAlertResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openCalls = append(f.openCalls, *a)
	if existing, ok := f.open[a.DedupKey]; ok {
		existing.FiredCount++
		existing.LastFiredAt = a.LastFiredAt
		return &domain.OpenAlertResult{Alert: existing, Opened: false}, nil
	}
	if f.open == nil {
		f.open = map[string]*domain.Alert{}
	}
	cp := *a
	f.open[a.DedupKey] = &cp
	f.openedLog = append(f.openedLog, a.DedupKey)
	return &domain.OpenAlertResult{Alert: &cp, Opened: true}, nil
}

func (f *fakeAlertMeta) ListOpenAlerts(_ context.Context, _ domain.OrgID) ([]domain.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listOpenN++
	out := make([]domain.Alert, 0, len(f.open))
	for _, a := range f.open {
		out = append(out, *a)
	}
	return out, nil
}

func (f *fakeAlertMeta) ResolveAlertByDedupKey(_ context.Context, _ domain.OrgID, projectID domain.ProjectID, dedupKey string, _ time.Time, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, dedupKey)
	f.resolved = append(f.resolved, resolvedRow{projectID: projectID, dedupKey: dedupKey, reason: reason})
	return nil
}

func (f *fakeAlertMeta) ListOrgIDs(context.Context) ([]domain.OrgID, error) { return f.orgIDs, nil }

func (f *fakeAlertMeta) GetAlert(context.Context, domain.OrgID, domain.AlertID) (*domain.Alert, error) {
	return nil, nil
}

// ResolvePolicyForOpen returns a fixed default policy ID so evaluator tests
// don't need to configure real policies, unless resolvePolicyID is set (Task
// 7's policy-propagation table test). Every call is recorded regardless of
// outcome so a test can assert which routing key a trigger passed through.
func (f *fakeAlertMeta) ResolvePolicyForOpen(_ context.Context, orgID domain.OrgID, projectID domain.ProjectID, routingKey *domain.RoutingKeyID) (domain.EscalationPolicyID, error) {
	f.mu.Lock()
	f.resolvePolicyCalls = append(f.resolvePolicyCalls, resolvePolicyCall{orgID: orgID, projectID: projectID, routingKey: routingKey})
	f.mu.Unlock()
	if f.resolvePolicyErr != nil {
		return "", f.resolvePolicyErr
	}
	if f.resolvePolicyID != "" {
		return f.resolvePolicyID, nil
	}
	return "ep_default", nil
}

func (f *fakeAlertMeta) GetDefaultEscalationPolicy(_ context.Context, _ domain.OrgID) (*domain.EscalationPolicy, error) {
	return &domain.EscalationPolicy{ID: "ep_default", IsDefault: true}, nil
}

func (f *fakeAlertMeta) LookupOpenAlertByDedup(_ context.Context, _ domain.OrgID, _ domain.ProjectID, dedupKey string) (*domain.Alert, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.open[dedupKey]; ok {
		cp := *a
		return &cp, nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeAlertMeta) RecordTimeline(_ context.Context, _ domain.AlertID, _ domain.OrgID, _ string, _, _ *domain.UserID, _ string, _ time.Time) error {
	return nil
}

func TestEvaluatorOpensOnFiring(t *testing.T) {
	meta := &fakeAlertMeta{orgIDs: []domain.OrgID{"o1"}}
	deps := &TriggerDeps{
		LatePings: &stubLatePings{mons: []domain.PingMonitor{
			{ID: "m1", OrgID: "o1", Kind: "cron", Name: "nightly"},
		}},
	}
	e := &Evaluator{Meta: meta, Triggers: deps, IDGen: func() string { return "al_seed" }}
	e.Tick(context.Background(), time.Now())
	if len(meta.open) != 1 {
		t.Fatalf("expected 1 open: %+v", meta.open)
	}
}

func TestEvaluatorAutoResolvesOnClear(t *testing.T) {
	meta := &fakeAlertMeta{
		orgIDs: []domain.OrgID{"o1"},
		open: map[string]*domain.Alert{
			"cron_missed:m1": {
				ID: "al_old", OrgID: "o1", ProjectID: "p1", DedupKey: "cron_missed:m1",
				Source: domain.AlertSourceTrigger, TriggerKind: "cron_missed",
				Status: domain.AlertStatusOpen, LastFiredAt: time.Now().Add(-time.Minute),
			},
		},
	}
	// LatePings empty → cron_missed condition is CLEAR.
	deps := &TriggerDeps{LatePings: &stubLatePings{mons: nil}}
	e := &Evaluator{Meta: meta, Triggers: deps}
	e.Tick(context.Background(), time.Now())
	if len(meta.resolved) != 1 || meta.resolved[0].reason != "cleared" {
		t.Fatalf("expected one cleared auto-resolve, got %+v", meta.resolved)
	}
	// The store resolves a dedup key within a project: the alert's own.
	if meta.resolved[0].projectID != "p1" {
		t.Errorf("resolved with project %q, want the alert's p1", meta.resolved[0].projectID)
	}
}

func TestEvaluatorStaleSweep(t *testing.T) {
	meta := &fakeAlertMeta{
		orgIDs: []domain.OrgID{"o1"},
		open: map[string]*domain.Alert{
			"k": {
				ID: "al_old", OrgID: "o1", DedupKey: "k",
				Source: domain.AlertSourceTrigger, TriggerKind: "cron_missed",
				Status:      domain.AlertStatusOpen,
				LastFiredAt: time.Now().Add(-25 * time.Hour),
			},
		},
	}
	deps := &TriggerDeps{LatePings: &stubLatePings{mons: nil}}
	e := &Evaluator{Meta: meta, Triggers: deps}
	e.Tick(context.Background(), time.Now())
	// Should resolve either via 'cleared' (no longer firing) OR 'stale'.
	// In this case 'cleared' wins since LatePings is empty. Ensure something
	// resolved it.
	if len(meta.resolved) != 1 {
		t.Fatalf("expected one resolved: %+v", meta.resolved)
	}
}

func TestEvaluatorExternalAlertNotAutoResolved(t *testing.T) {
	meta := &fakeAlertMeta{
		orgIDs: []domain.OrgID{"o1"},
		open: map[string]*domain.Alert{
			"wazuh:99": {
				ID: "al_ext", OrgID: "o1", DedupKey: "wazuh:99",
				Source: domain.AlertSourceIngest, // external
				Status: domain.AlertStatusOpen, LastFiredAt: time.Now(),
			},
		},
	}
	deps := &TriggerDeps{LatePings: &stubLatePings{mons: nil}}
	e := &Evaluator{Meta: meta, Triggers: deps}
	e.Tick(context.Background(), time.Now())
	if len(meta.resolved) != 0 {
		t.Fatalf("external alerts must not auto-resolve: %+v", meta.resolved)
	}
}
