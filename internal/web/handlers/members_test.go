// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

// fakeMembersMeta is an in-memory implementation of MembersMetaStore for tests.
type fakeMembersMeta struct {
	mu          sync.Mutex
	users       map[domain.UserID]*domain.User
	memberships []domain.Membership
	invitations []*domain.Invitation
	projects    []domain.Project
	scope       map[domain.UserID][]domain.ProjectID
}

func newFakeMembersMeta() *fakeMembersMeta {
	return &fakeMembersMeta{
		users: make(map[domain.UserID]*domain.User),
	}
}

func (f *fakeMembersMeta) GetUserByID(_ context.Context, id domain.UserID) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return u, nil
}

func (f *fakeMembersMeta) ListMembershipsForOrg(_ context.Context, orgID domain.OrgID) ([]domain.Membership, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.Membership
	for _, m := range f.memberships {
		if m.OrgID == orgID {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeMembersMeta) RemoveMembership(_ context.Context, orgID domain.OrgID, userID domain.UserID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []domain.Membership
	for _, m := range f.memberships {
		if !(m.OrgID == orgID && m.UserID == userID) {
			kept = append(kept, m)
		}
	}
	f.memberships = kept
	return nil
}

func (f *fakeMembersMeta) CreateInvitation(_ context.Context, i *domain.Invitation) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *i
	f.invitations = append(f.invitations, &cp)
	return nil
}

// GetInvitation mirrors the store contract: org-scoped, so another org's id
// is simply not found. The handler no longer does its own tenant check, so the
// fake has to carry the same guarantee or the isolation test tests nothing.
func (f *fakeMembersMeta) GetInvitation(_ context.Context, orgID domain.OrgID, id domain.InvitationID) (*domain.Invitation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invitations {
		if inv.ID == id && inv.OrgID == orgID {
			cp := *inv
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (f *fakeMembersMeta) ListPendingInvitations(_ context.Context, orgID domain.OrgID) ([]domain.Invitation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	var out []domain.Invitation
	for _, inv := range f.invitations {
		if inv.OrgID == orgID &&
			inv.AcceptedAt == nil &&
			inv.RevokedAt == nil &&
			inv.ExpiresAt.After(now) {
			out = append(out, *inv)
		}
	}
	return out, nil
}

func (f *fakeMembersMeta) RemoveUserFromAllRotations(_ context.Context, _ domain.OrgID, _ domain.UserID) ([]domain.RotationID, error) {
	return nil, nil
}

func (f *fakeMembersMeta) RevokeInvitation(_ context.Context, orgID domain.OrgID, id domain.InvitationID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invitations {
		if inv.ID == id && inv.OrgID == orgID && inv.AcceptedAt == nil && inv.RevokedAt == nil {
			t := at
			inv.RevokedAt = &t
		}
	}
	return nil
}

// helpers

func (f *fakeMembersMeta) addUser(id domain.UserID, email string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[id] = &domain.User{ID: id, Email: email, CreatedAt: time.Now()}
}

func (f *fakeMembersMeta) addMembership(orgID domain.OrgID, userID domain.UserID, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.memberships = append(f.memberships, domain.Membership{
		OrgID: orgID, UserID: userID, Role: role,
		JoinedAt: time.Now(), Source: "manual",
	})
}

func (f *fakeMembersMeta) addInvitation(orgID domain.OrgID, email string, role string, invBy domain.UserID) *domain.Invitation {
	f.mu.Lock()
	defer f.mu.Unlock()
	inv := &domain.Invitation{
		ID:        domain.InvitationID("inv_test_" + email),
		OrgID:     orgID,
		Email:     email,
		Role:      role,
		Token:     "tok_" + email,
		InvitedBy: invBy,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	}
	f.invitations = append(f.invitations, inv)
	return inv
}

// membersTestCtx builds an authenticated context for org_1 with the given user.
func membersTestCtx(userID domain.UserID) context.Context {
	ctx := auth.WithUserForTest(context.Background(), userID)
	return auth.WithActiveOrgForTest(ctx, "org_1")
}

// buildMembersHandler assembles a handler with fake templates suitable for unit tests.
func buildMembersHandler(meta *fakeMembersMeta, smtpSender *notify.SMTP) *MembersHandler {
	if smtpSender == nil {
		smtpSender = notify.New(notify.SMTPConfig{}) // no-op (empty host)
	}
	return NewMembersHandler(meta, smtpSender, buildTestMembersTemplates(), "http://localhost:8080")
}

// buildTestMembersTemplates returns minimal templates sufficient for the test assertions.
func buildTestMembersTemplates() map[string]*template.Template {
	const baseHTML = `{{define "base"}}<!DOCTYPE html><html><body>{{block "content" .}}{{end}}</body></html>{{end}}`
	const membersHTML = `{{define "title"}}Members{{end}}
{{define "content"}}
{{range .Members}}<div class="member">{{.Email}}</div>{{end}}
{{range .Pending}}<div class="pending">{{.Email}}</div>{{end}}
{{if .FlashInvited}}<div class="flash-invited">{{.FlashInvited}}</div>{{end}}
{{if .FlashResent}}<div class="flash-resent">{{.FlashResent}}</div>{{end}}
{{end}}
{{template "base" .}}`

	mkTmpl := func(src string) *template.Template {
		t, err := template.New("").Parse(baseHTML)
		if err != nil {
			panic(err)
		}
		t, err = t.Parse(src)
		if err != nil {
			panic(err)
		}
		return t
	}

	return map[string]*template.Template{
		"members_list": mkTmpl(membersHTML),
	}
}

// --- Tests ---

func TestMembers_ListShowsActiveAndPending(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addUser("u_other", "bob@example.com")
	meta.addMembership("org_1", "u_admin", "owner")
	meta.addMembership("org_1", "u_other", "responder")
	meta.addInvitation("org_1", "alice@example.com", "viewer", "u_admin")

	h := buildMembersHandler(meta, nil)
	req := httptest.NewRequest(http.MethodGet, "/members", nil).
		WithContext(membersTestCtx("u_admin"))
	rec := httptest.NewRecorder()
	h.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "admin@example.com") {
		t.Error("body missing admin@example.com")
	}
	if !strings.Contains(body, "bob@example.com") {
		t.Error("body missing bob@example.com")
	}
	if !strings.Contains(body, "alice@example.com") {
		t.Error("body missing alice@example.com (pending)")
	}
}

func TestMembers_InviteCreatesInvitation_AndSendsEmail(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")

	var sentTo []string
	smtpSender := notify.New(notify.SMTPConfig{Host: "test", Port: 25}).
		WithSendMail(func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
			sentTo = append(sentTo, to...)
			return nil
		})

	h := buildMembersHandler(meta, smtpSender)

	form := url.Values{"email": {"alice@example.com"}, "role": {"responder"}}
	req := httptest.NewRequest(http.MethodPost, "/members/invite",
		strings.NewReader(form.Encode())).
		WithContext(membersTestCtx("u_admin"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Invite(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("want redirect 303, got %d: %s", rec.Code, rec.Body.String())
	}

	// Check invitation was created.
	pending, _ := meta.ListPendingInvitations(context.Background(), "org_1")
	if len(pending) != 1 {
		t.Fatalf("want 1 pending invitation, got %d", len(pending))
	}
	inv := pending[0]
	if inv.Email != "alice@example.com" {
		t.Errorf("email: want alice@example.com, got %s", inv.Email)
	}
	if inv.Role != "responder" {
		t.Errorf("role: want responder, got %s", inv.Role)
	}
	if inv.Token == "" {
		t.Error("token is empty")
	}
	if inv.ExpiresAt.Before(time.Now().Add(6 * 24 * time.Hour)) {
		t.Error("expires_at should be ~7 days from now")
	}

	// Check SMTP was called.
	if len(sentTo) == 0 {
		t.Error("smtp not called; expected email to alice@example.com")
	} else if sentTo[0] != "alice@example.com" {
		t.Errorf("smtp sent to %q, want alice@example.com", sentTo[0])
	}
}

func TestMembers_InviteRejectsOwnerRole(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")

	h := buildMembersHandler(meta, nil)

	form := url.Values{"email": {"alice@example.com"}, "role": {"owner"}}
	req := httptest.NewRequest(http.MethodPost, "/members/invite",
		strings.NewReader(form.Encode())).
		WithContext(membersTestCtx("u_admin"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Invite(rec, req)

	// Should redirect with error, no invitation created.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("want redirect, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "error=owner_not_allowed") {
		t.Errorf("redirect location %q missing error=owner_not_allowed", loc)
	}

	pending, _ := meta.ListPendingInvitations(context.Background(), "org_1")
	if len(pending) != 0 {
		t.Errorf("want 0 invitations, got %d", len(pending))
	}
}

func TestMembers_RemoveSelfReturns400(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addMembership("org_1", "u_admin", "owner")

	h := buildMembersHandler(meta, nil)

	req := httptest.NewRequest(http.MethodPost, "/members/u_admin/remove", nil).
		WithContext(membersTestCtx("u_admin"))
	req.SetPathValue("user_id", "u_admin")
	rec := httptest.NewRecorder()
	h.Remove(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Membership should still exist.
	ms, _ := meta.ListMembershipsForOrg(context.Background(), "org_1")
	if len(ms) != 1 {
		t.Errorf("want membership intact, got %d memberships", len(ms))
	}
}

func TestMembers_RemoveLastOwnerReturns400(t *testing.T) {
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addUser("u_bob", "bob@example.com")
	// Only u_admin is an owner.
	meta.addMembership("org_1", "u_admin", "owner")
	meta.addMembership("org_1", "u_bob", "owner")

	h := buildMembersHandler(meta, nil)

	// Remove u_bob (second owner) — should work.
	req1 := httptest.NewRequest(http.MethodPost, "/members/u_bob/remove", nil).
		WithContext(membersTestCtx("u_admin"))
	req1.SetPathValue("user_id", "u_bob")
	rec1 := httptest.NewRecorder()
	h.Remove(rec1, req1)
	if rec1.Code != http.StatusSeeOther {
		t.Fatalf("removing second owner: want 303, got %d", rec1.Code)
	}

	// Now u_admin is the only owner. Add u_bob back as owner.
	meta.addMembership("org_1", "u_bob", "owner")

	// Remove u_admin (would be last if u_bob also removed): try removing u_bob first
	// so u_admin is last owner, then try remove u_admin.
	req2 := httptest.NewRequest(http.MethodPost, "/members/u_bob/remove", nil).
		WithContext(membersTestCtx("u_admin"))
	req2.SetPathValue("user_id", "u_bob")
	rec2 := httptest.NewRecorder()
	h.Remove(rec2, req2)
	if rec2.Code != http.StatusSeeOther {
		t.Fatalf("removing u_bob again: want 303, got %d", rec2.Code)
	}

	// u_admin is now the only owner. Attempt self-remove → 400 (self guard fires first).
	req3 := httptest.NewRequest(http.MethodPost, "/members/u_admin/remove", nil).
		WithContext(membersTestCtx("u_admin"))
	req3.SetPathValue("user_id", "u_admin")
	rec3 := httptest.NewRecorder()
	h.Remove(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("self-remove last owner: want 400, got %d", rec3.Code)
	}
}

func TestMembers_RemoveLastOwnerViaOtherUser(t *testing.T) {
	// Owner admin tries to remove the only other owner (alice_owner) — should fail.
	meta := newFakeMembersMeta()
	meta.addUser("u_admin", "admin@example.com")
	meta.addUser("u_alice", "alice@example.com")
	meta.addMembership("org_1", "u_admin", "owner")
	meta.addMembership("org_1", "u_alice", "owner")

	h := buildMembersHandler(meta, nil)

	// Remove u_alice so u_admin becomes sole owner, then add a non-owner and try remove u_admin via themselves.
	req := httptest.NewRequest(http.MethodPost, "/members/u_alice/remove", nil).
		WithContext(membersTestCtx("u_admin"))
	req.SetPathValue("user_id", "u_alice")
	rec := httptest.NewRecorder()
	h.Remove(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("removing u_alice (second owner) should succeed, got %d", rec.Code)
	}

	// Now add a second non-owner admin so they can try to remove u_admin (last owner).
	meta.addUser("u_mgr", "mgr@example.com")
	meta.addMembership("org_1", "u_mgr", "admin")

	req2 := httptest.NewRequest(http.MethodPost, "/members/u_admin/remove", nil).
		WithContext(membersTestCtx("u_mgr"))
	req2.SetPathValue("user_id", "u_admin")
	rec2 := httptest.NewRecorder()
	h.Remove(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("removing last owner: want 400, got %d: %s", rec2.Code, rec2.Body.String())
	}
}

// --- per-project scope (added with membership_projects) ---

func (f *fakeMembersMeta) ListProjects(_ context.Context, _ domain.OrgID) ([]domain.Project, error) {
	return f.projects, nil
}

func (f *fakeMembersMeta) GetMemberProjectScope(_ context.Context, _ domain.OrgID, userID domain.UserID) ([]domain.ProjectID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scope[userID], nil
}

func (f *fakeMembersMeta) SetMemberProjectScope(_ context.Context, _ domain.OrgID, userID domain.UserID, ids []domain.ProjectID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.scope == nil {
		f.scope = map[domain.UserID][]domain.ProjectID{}
	}
	if len(ids) == 0 {
		delete(f.scope, userID)
		return nil
	}
	f.scope[userID] = ids
	return nil
}

func (f *fakeMembersMeta) ListAgentKeys(_ context.Context, _ domain.OrgID, _ domain.UserID) ([]domain.AgentKey, error) {
	return nil, nil
}

func TestRemoveConfirmNamesTheAgentKeys(t *testing.T) {
	for _, tc := range []struct {
		keys    []string
		keysErr bool
		want    string
	}{
		{nil, false, "Remove bob@example.com?"},
		{[]string{"ci-shop"}, false, "Remove bob@example.com? This revokes 1 agent key: ci-shop. Re-create any key still needed under your own name first."},
		{[]string{"laptop", "ci-shop"}, false, "Remove bob@example.com? This revokes 2 agent keys: laptop, ci-shop. Re-create any key still needed under your own name first."},
		// A fail-safe: when the agent keys could not even be listed, the
		// confirmation must not silently look like there are none — the
		// member's keys are still revoked either way.
		{nil, true, "Remove bob@example.com? Could not list this member's agent keys; they will still be revoked. Re-create any key still needed under your own name first."},
	} {
		if got := removeConfirm("bob@example.com", tc.keys, tc.keysErr); got != tc.want {
			t.Errorf("removeConfirm(%v, keysErr=%v) = %q, want %q", tc.keys, tc.keysErr, got, tc.want)
		}
	}
}
