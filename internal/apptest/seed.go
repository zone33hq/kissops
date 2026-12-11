// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

import (
	"github.com/zone33hq/kissops/internal/domain"
)

// Seed is the fixture's one standard org: a project, an ingest token, a
// webhook channel wired to a.Notify, and a default escalation policy with one
// zero-delay stage targeting that channel. Built once per App and cached.
type Seed struct {
	OrgID       domain.OrgID
	AdminID     domain.UserID
	ProjectID   domain.ProjectID
	ProjectSlug string
	DSNToken    string                       // IngestToken.Token
	ChannelID   domain.NotificationChannelID // kind webhook, delivered to a.Notify
	PolicyID    domain.EscalationPolicyID    // default policy: one stage, delay 0, ChannelIDs{ChannelID}
}

const seedOrgID = domain.OrgID("self")

// buildSeed creates the standard seed data. Called once by App.Seed, under
// a.mu, so the caching in App.Seed is what makes this idempotent per App.
func (a *App) buildSeed() *Seed {
	t := a.T
	t.Helper()
	now := a.Clock.Now()

	// The admin user already exists — SelfHostedBootstrap (inside app.Build)
	// created it. Looked up rather than recreated.
	admin, err := a.C.Meta.GetUserByEmail(a.Ctx(), a.C.Cfg.InitAdminEmail)
	if err != nil {
		t.Fatalf("apptest: seed: look up admin %q: %v", a.C.Cfg.InitAdminEmail, err)
	}

	// Every Create* below writes tenant data, so it needs the org bound on the
	// context the way scope_leak_test.go's seedExcludedProjectData does — a
	// bare context writes nothing under Postgres row-level security.
	orgCtx := a.OrgCtx(seedOrgID)

	proj := &domain.Project{
		ID: "p_seed", OrgID: seedOrgID, Slug: "seed", Name: "Seed Project", CreatedAt: now,
	}
	if err := a.C.Meta.CreateProject(orgCtx, proj); err != nil {
		t.Fatalf("apptest: seed: CreateProject: %v", err)
	}

	tok := &domain.IngestToken{
		ID: "tok_seed", OrgID: seedOrgID, ProjectID: proj.ID,
		Token: "seedtoken0123456789abcdef", CreatedAt: now,
	}
	if err := a.C.Meta.CreateIngestToken(orgCtx, tok); err != nil {
		t.Fatalf("apptest: seed: CreateIngestToken: %v", err)
	}

	ch := &domain.NotificationChannel{
		ID: "ch_seed", OrgID: seedOrgID, Name: "recorder", Kind: domain.NotifyWebhook,
		Config: map[string]string{"url": "http://recorder"}, CreatedAt: now,
	}
	if err := a.C.Meta.CreateNotificationChannel(orgCtx, ch); err != nil {
		t.Fatalf("apptest: seed: CreateNotificationChannel: %v", err)
	}

	// SelfHostedBootstrap already installed one org-default escalation policy
	// (empty stage, no channels) during app.Build. GetDefaultEscalationPolicy
	// has no tiebreak beyond "is_default = 1 LIMIT 1", so leaving that row
	// marked default alongside pol_seed would make which one resolves
	// nondeterministic. Demote it first so pol_seed is unambiguously *the*
	// default the evaluator/escalator resolve to.
	if existing, err := a.C.Meta.GetDefaultEscalationPolicy(orgCtx, seedOrgID); err == nil && existing != nil && existing.ID != "pol_seed" {
		existing.IsDefault = false
		if err := a.C.Meta.UpsertEscalationPolicy(orgCtx, existing); err != nil {
			t.Fatalf("apptest: seed: demote bootstrap default policy: %v", err)
		}
	}

	pol := &domain.EscalationPolicy{
		ID: "pol_seed", OrgID: seedOrgID, Name: "seed", IsDefault: true,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{ch.ID}}},
		CreatedAt: now,
	}
	if err := a.C.Meta.UpsertEscalationPolicy(orgCtx, pol); err != nil {
		t.Fatalf("apptest: seed: UpsertEscalationPolicy: %v", err)
	}

	return &Seed{
		OrgID:       seedOrgID,
		AdminID:     admin.ID,
		ProjectID:   proj.ID,
		ProjectSlug: proj.Slug,
		DSNToken:    tok.Token,
		ChannelID:   ch.ID,
		PolicyID:    pol.ID,
	}
}
