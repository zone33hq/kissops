// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

func buildMembersAPI(meta *fakeMembersMeta, smtpSender *notify.SMTP) *MembersAPI {
	if smtpSender == nil {
		smtpSender = notify.New(notify.SMTPConfig{})
	}
	return NewMembersAPI(meta, smtpSender, "http://localhost:8080")
}

// membersAPITestCtx returns an admin context for org_1.
func membersAPITestCtx(userID domain.UserID) context.Context {
	ctx := auth.WithUserForTest(context.Background(), userID)
	return auth.WithActiveOrgForTest(ctx, "org_1")
}

func TestMembersAPI_List(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addUser("u_bob", "bob@example.com")
	meta.addMembership("org_1", "u_admin", "owner")
	meta.addMembership("org_1", "u_bob", "responder")
	meta.addInvitation("org_1", "alice@example.com", "viewer", "u_admin")
	// Add a member to a different org — must not appear.
	meta.addUser("u_other", "other@example.com")
	meta.addMembership("org_2", "u_other", "owner")

	api := buildMembersAPI(meta, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/members", nil).
		WithContext(membersAPITestCtx("u_admin"))
	rec := httptest.NewRecorder()
	api.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Members []memberJSON        `json:"members"`
		Pending []pendingInviteJSON `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Should contain org_1 members only.
	if len(resp.Members) != 2 {
		t.Fatalf("want 2 members, got %d: %+v", len(resp.Members), resp.Members)
	}
	emails := map[string]bool{}
	for _, m := range resp.Members {
		emails[m.Email] = true
	}
	if !emails["admin@example.com"] || !emails["bob@example.com"] {
		t.Errorf("members missing expected emails: %v", emails)
	}
	if emails["other@example.com"] {
		t.Error("other org member should not appear")
	}

	// Pending invitation.
	if len(resp.Pending) != 1 {
		t.Fatalf("want 1 pending, got %d", len(resp.Pending))
	}
	if resp.Pending[0].Email != "alice@example.com" {
		t.Errorf("pending email: want alice@example.com, got %s", resp.Pending[0].Email)
	}
	if resp.Pending[0].Role != "viewer" {
		t.Errorf("pending role: want viewer, got %s", resp.Pending[0].Role)
	}
}

func TestMembersAPI_Invite_HappyPath(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")

	var sentTo []string
	smtpSender := notify.New(notify.SMTPConfig{Host: "test", Port: 25}).
		WithSendMail(func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
			sentTo = append(sentTo, to...)
			return nil
		})

	api := buildMembersAPI(meta, smtpSender)

	body := bytes.NewBufferString(`{"email":"newuser@example.com","role":"responder"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/members/invite", body).
		WithContext(membersAPITestCtx("u_admin"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Invite(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Invitation pendingInviteJSON `json:"invitation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Invitation.Email != "newuser@example.com" {
		t.Errorf("email: want newuser@example.com, got %s", resp.Invitation.Email)
	}
	if resp.Invitation.Role != "responder" {
		t.Errorf("role: want responder, got %s", resp.Invitation.Role)
	}
	if resp.Invitation.ID == "" {
		t.Error("invitation ID should not be empty")
	}
	if !strings.HasPrefix(resp.Invitation.ID, "inv_") {
		t.Errorf("invitation ID should start with inv_, got %s", resp.Invitation.ID)
	}
	// Verify expiry is ~7 days out.
	exp, err := time.Parse(time.RFC3339, resp.Invitation.ExpiresAt)
	if err != nil {
		t.Fatalf("parse expires_at: %v", err)
	}
	if exp.Before(time.Now().Add(6 * 24 * time.Hour)) {
		t.Error("expires_at should be ~7 days from now")
	}

	// SMTP should have been called.
	if len(sentTo) == 0 {
		t.Error("smtp not called")
	} else if sentTo[0] != "newuser@example.com" {
		t.Errorf("smtp sent to %q, want newuser@example.com", sentTo[0])
	}

	// Invitation should be persisted.
	pending, _ := meta.ListPendingInvitations(context.Background(), "org_1")
	if len(pending) != 1 {
		t.Fatalf("want 1 pending invitation, got %d", len(pending))
	}
}

func TestMembersAPI_Invite_BadRole(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")

	api := buildMembersAPI(meta, nil)

	body := bytes.NewBufferString(`{"email":"newuser@example.com","role":"owner"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/members/invite", body).
		WithContext(membersAPITestCtx("u_admin"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Invite(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for role=owner, got %d: %s", rec.Code, rec.Body.String())
	}

	pending, _ := meta.ListPendingInvitations(context.Background(), "org_1")
	if len(pending) != 0 {
		t.Errorf("want 0 invitations after owner role rejection, got %d", len(pending))
	}
}

func TestMembersAPI_Invite_InvalidRole(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")

	api := buildMembersAPI(meta, nil)

	body := bytes.NewBufferString(`{"email":"newuser@example.com","role":"superuser"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/members/invite", body).
		WithContext(membersAPITestCtx("u_admin"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Invite(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for invalid role, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMembersAPI_RevokeInvitation(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")
	inv := meta.addInvitation("org_1", "alice@example.com", "viewer", "u_admin")

	api := buildMembersAPI(meta, nil)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/invitations/"+string(inv.ID), nil).
		WithContext(membersAPITestCtx("u_admin"))
	req.SetPathValue("id", string(inv.ID))
	rec := httptest.NewRecorder()
	api.RevokeInvitation(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("want 204, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invitation should no longer be pending.
	pending, _ := meta.ListPendingInvitations(context.Background(), "org_1")
	if len(pending) != 0 {
		t.Errorf("want 0 pending after revoke, got %d", len(pending))
	}
}

func TestMembersAPI_RevokeInvitation_TenantIsolation(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")
	// Invitation belongs to org_2 — current user is in org_1.
	inv := meta.addInvitation("org_2", "hacker@example.com", "viewer", "u_admin")

	api := buildMembersAPI(meta, nil)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/invitations/"+string(inv.ID), nil).
		WithContext(membersAPITestCtx("u_admin"))
	req.SetPathValue("id", string(inv.ID))
	rec := httptest.NewRecorder()
	api.RevokeInvitation(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("want 404 for cross-tenant revoke, got %d", rec.Code)
	}
}
