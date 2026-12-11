// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestMetaStoreMutatorsAreOrgScoped covers the MetaStore methods that used to
// address a row by its id alone: RevokeIngestToken, RevokeInvitation,
// GetInvitation, TouchAPIKey, AccessDropStatic, UpdateMonitorTLSExpiry and
// ListAlertTimeline. Every one of them was reachable with a guessed id from
// any authenticated session, because the tenant check — where it existed at
// all — lived in the handler rather than the query.
//
// Each case seeds a row in org A and then asks for it as org B. The assertion
// is always the same: org B must see and change nothing.
func TestMetaStoreMutatorsAreOrgScoped(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	defer db.Close()
	m := NewMetaStore(db)
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)

	const (
		orgA = domain.OrgID("org_a")
		orgB = domain.OrgID("org_b")
	)
	for _, o := range []domain.OrgID{orgA, orgB} {
		if err := m.CreateOrg(ctx, &domain.Org{ID: o, Name: string(o), Plan: "self_hosted", CreatedAt: now}); err != nil {
			t.Fatalf("CreateOrg %s: %v", o, err)
		}
	}
	if err := m.CreateProject(ctx, &domain.Project{ID: "p_a", OrgID: orgA, Slug: "web", Name: "web", CreatedAt: now}); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	t.Run("RevokeIngestToken", func(t *testing.T) {
		tok := &domain.IngestToken{ID: "tok_a", OrgID: orgA, ProjectID: "p_a", Token: "secret_a", CreatedAt: now}
		if err := m.CreateIngestToken(ctx, tok); err != nil {
			t.Fatalf("CreateIngestToken: %v", err)
		}
		if err := m.RevokeIngestToken(ctx, orgB, "tok_a"); err != nil {
			t.Fatalf("RevokeIngestToken as org B: %v", err)
		}
		got, err := m.LookupIngestToken(ctx, "secret_a")
		if err != nil || got == nil {
			t.Fatalf("org B revoked org A's ingest token (lookup err=%v)", err)
		}
	})

	t.Run("Invitations", func(t *testing.T) {
		inv := &domain.Invitation{
			ID: "inv_a", OrgID: orgA, Email: "x@example.com", Role: "viewer",
			Token: "invtok_a", InvitedBy: "u_1", CreatedAt: now, ExpiresAt: now.Add(72 * time.Hour),
		}
		if err := m.CreateInvitation(ctx, inv); err != nil {
			t.Fatalf("CreateInvitation: %v", err)
		}
		if _, err := m.GetInvitation(ctx, orgB, "inv_a"); err == nil {
			t.Error("GetInvitation returned org A's invitation to org B")
		}
		if err := m.RevokeInvitation(ctx, orgB, "inv_a", now.Add(time.Hour)); err != nil {
			t.Fatalf("RevokeInvitation as org B: %v", err)
		}
		got, err := m.GetInvitation(ctx, orgA, "inv_a")
		if err != nil {
			t.Fatalf("GetInvitation as owner: %v", err)
		}
		if got.RevokedAt != nil {
			t.Error("org B revoked org A's invitation")
		}
	})

	t.Run("TouchAPIKey", func(t *testing.T) {
		k := &domain.APIKey{ID: "ak_a", OrgID: orgA, Name: "ci", Prefix: "kops_ab", Hash: "hash_a", CreatedAt: now}
		if err := m.CreateAPIKey(ctx, k); err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		if err := m.TouchAPIKey(ctx, orgB, "ak_a", now.Add(time.Minute)); err != nil {
			t.Fatalf("TouchAPIKey as org B: %v", err)
		}
		got, err := m.LookupAPIKeyByHash(ctx, "hash_a")
		if err != nil {
			t.Fatalf("LookupAPIKeyByHash: %v", err)
		}
		if got.LastUsedAt != nil {
			t.Error("org B stamped last_used_at on org A's API key")
		}
	})

	t.Run("AccessDropStatic", func(t *testing.T) {
		// The flag defaults ON, and the method also returns true on error, so
		// a wrong-org read cannot be told apart by the value alone — assert on
		// the error instead.
		if _, err := m.AccessDropStatic(ctx, orgB, "p_a"); err == nil {
			t.Error("AccessDropStatic read org A's project setting for org B")
		}
		if _, err := m.AccessDropStatic(ctx, orgA, "p_a"); err != nil {
			t.Errorf("AccessDropStatic failed inside the owning org: %v", err)
		}
	})

	t.Run("UpdateMonitorTLSExpiry", func(t *testing.T) {
		mon := &domain.PingMonitor{
			ID: "mon_a", OrgID: orgA, ProjectID: "p_a", Name: "api", Kind: "uptime",
			Token: "montok_a", ExpectedEvery: time.Minute, GraceWindow: 30 * time.Second,
			URL: "https://example.com", CreatedAt: now,
		}
		if err := m.UpsertPingMonitor(ctx, mon); err != nil {
			t.Fatalf("UpsertPingMonitor: %v", err)
		}
		exp := now.Add(30 * 24 * time.Hour)
		if err := m.UpdateMonitorTLSExpiry(ctx, orgB, "mon_a", &exp); err != nil {
			t.Fatalf("UpdateMonitorTLSExpiry as org B: %v", err)
		}
		got, err := m.GetPingMonitor(ctx, orgA, "mon_a")
		if err != nil {
			t.Fatalf("GetPingMonitor: %v", err)
		}
		if got.TLSExpiresAt != nil {
			t.Error("org B wrote a TLS expiry onto org A's monitor")
		}
	})

	t.Run("ListAlertTimeline", func(t *testing.T) {
		// alert_timeline has an FK to alerts, so the alert has to exist first,
		// and OpenAlert insists on a resolved policy.
		mustCreateDefaultPolicy(t, ctx, m, orgA, "ep_a")
		if _, err := m.OpenAlert(ctx, &domain.Alert{
			ID: "al_a", OrgID: orgA, ProjectID: "p_a", Source: domain.AlertSourceTrigger,
			DedupKey: "dk_a", Severity: domain.SeverityError,
			Title: "boom", OpenedAt: now, LastFiredAt: now, PolicyID: "ep_a",
		}); err != nil {
			t.Fatalf("OpenAlert: %v", err)
		}
		if err := m.RecordTimeline(ctx, "al_a", orgA, "fired", nil, nil, "boom", now); err != nil {
			t.Fatalf("RecordTimeline: %v", err)
		}
		if got, err := m.ListAlertTimeline(ctx, orgB, "al_a", nil); err != nil || len(got) != 0 {
			t.Errorf("ListAlertTimeline leaked %d of org A's entries to org B (err=%v)", len(got), err)
		}
		if got, err := m.ListAlertTimeline(ctx, orgA, "al_a", nil); err != nil || len(got) != 1 {
			t.Errorf("ListAlertTimeline returned %d entries to the owning org (err=%v), want 1", len(got), err)
		}
	})
}
