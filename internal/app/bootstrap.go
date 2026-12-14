// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"golang.org/x/crypto/bcrypt"
)

// SelfHostedBootstrap creates a single Org + admin user + default project +
// ingest token on first boot (no orgs exist). Idempotent: re-running on a
// populated DB is a no-op.
func SelfHostedBootstrap(ctx context.Context, meta domain.MetaStore, cfg Config) error {
	if cfg.InitAdminEmail == "" || cfg.InitAdminPass == "" {
		return fmt.Errorf("self-hosted bootstrap requires INIT_ADMIN_EMAIL and INIT_ADMIN_PASSWORD")
	}
	// Everything below belongs to the org this function is creating, so bind
	// the tenant scope to it up front. Without this the membership, project and
	// token inserts are rejected by row-level security on Postgres — correctly:
	// an unscoped session may not write tenant rows. The org row itself is
	// created on the privileged pool, since it cannot be scoped to an org that
	// does not exist yet.
	ctx = tenant.With(ctx, "self")
	now := time.Now().UTC()
	if _, err := meta.GetOrg(ctx, "self"); err == nil {
		// "self" already exists: this is not the first boot. SelfHostedBootstrap
		// is not transactional, so a crash between CreateOrg and the retention-
		// policy upsert below can leave "self" created but policy-less forever —
		// this guard is the only place that ever looks again. With the
		// partition-drop work, a policy-less org now holds the Postgres
		// partition drop for the WHOLE instance every pass (fail-closed), so
		// heal it here rather than leaving a landmine for the first crash at
		// exactly the wrong moment.
		if _, err := meta.GetRetentionPolicy(ctx, "self"); errors.Is(err, domain.ErrNotFound) {
			rp := domain.DefaultSelfHosted("self", now)
			if err := meta.UpsertRetentionPolicy(ctx, &rp); err != nil {
				return fmt.Errorf("repair missing retention policy: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("check retention policy: %w", err)
		}
		return nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("check org: %w", err)
	}

	// Checked only here, on the first boot, and before anything is written:
	// on later boots the value in .env is no longer used, and refusing it then
	// would stop an existing install from starting; checked after the org
	// existed, a refusal would turn the retry into a later boot with no admin.
	if err := checkInitAdminPassword(cfg.InitAdminPass); err != nil {
		return err
	}

	if err := meta.CreateOrg(ctx, &domain.Org{
		ID: "self", Name: "Self-Hosted", Plan: "self_hosted", CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("create org: %w", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.InitAdminPass), 12)
	if err != nil {
		return fmt.Errorf("bcrypt: %w", err)
	}
	uid := domain.UserID("u_" + randID())
	if err := meta.CreateUser(ctx, &domain.User{
		ID: uid, Email: cfg.InitAdminEmail, PasswordHash: hash, CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	if err := meta.AddMembership(ctx, &domain.Membership{
		OrgID: "self", UserID: uid, Role: "owner", JoinedAt: now,
		Source: "self_hosted_bootstrap",
	}); err != nil {
		return fmt.Errorf("add membership: %w", err)
	}

	pid := domain.ProjectID("p_" + randID())
	if err := meta.CreateProject(ctx, &domain.Project{
		ID: pid, OrgID: "self", Slug: "default", Name: "Default", CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("create project: %w", err)
	}
	if err := meta.CreateIngestToken(ctx, &domain.IngestToken{
		ID:        domain.IngestTokenID("tok_" + randID()),
		OrgID:     "self",
		ProjectID: pid,
		Token:     domain.NewTokenValue(24),
		CreatedAt: now,
	}); err != nil {
		return fmt.Errorf("create ingest token: %w", err)
	}

	rp := domain.DefaultSelfHosted("self", now)
	if err := meta.UpsertRetentionPolicy(ctx, &rp); err != nil {
		return fmt.Errorf("retention policy: %w", err)
	}

	// Seed default escalation policy with a single empty stage (delay=0).
	// Admin adds channels later; Task 11's escalator will use Stages.
	defaultPol := &domain.EscalationPolicy{
		ID:        domain.EscalationPolicyID("ep_" + randID()),
		OrgID:     "self",
		Name:      "default",
		IsDefault: true,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0, ChannelIDs: nil, UserIDs: nil}},
		CreatedAt: time.Now().UTC(),
	}
	if existing, _ := meta.GetDefaultEscalationPolicy(ctx, "self"); existing == nil {
		if err := meta.UpsertEscalationPolicy(ctx, defaultPol); err != nil {
			return fmt.Errorf("default escalation policy: %w", err)
		}
	}
	return nil
}

func randID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// initAdminPlaceholder is INIT_ADMIN_PASSWORD's value in .env.example. An
// install started with it unchanged has an owner password anyone who has read
// the repository knows.
const initAdminPlaceholder = "change-this-before-you-start"

// minInitAdminPassword is the shortest first-admin password accepted.
const minInitAdminPassword = 12

func checkInitAdminPassword(p string) error {
	if p == initAdminPlaceholder {
		return fmt.Errorf("INIT_ADMIN_PASSWORD is still the placeholder from .env.example: set a password of your own (at least %d characters) before the first start", minInitAdminPassword)
	}
	if len([]rune(p)) < minInitAdminPassword {
		return fmt.Errorf("INIT_ADMIN_PASSWORD is %d characters long: the first admin password needs at least %d", len([]rune(p)), minInitAdminPassword)
	}
	return nil
}
