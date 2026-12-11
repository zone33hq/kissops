// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// fakeInviteMeta is an in-memory implementation of InviteMetaStore for tests.
type fakeInviteMeta struct {
	mu           sync.Mutex
	users        map[domain.UserID]*domain.User
	usersByEmail map[string]*domain.User
	sessions     []*domain.Session
	invitations  []*domain.Invitation
	memberships  []domain.Membership
}

func newFakeInviteMeta() *fakeInviteMeta {
	return &fakeInviteMeta{
		users:        make(map[domain.UserID]*domain.User),
		usersByEmail: make(map[string]*domain.User),
	}
}

func (f *fakeInviteMeta) LookupInvitationByToken(_ context.Context, token string) (*domain.Invitation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invitations {
		if inv.Token == token {
			cp := *inv
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (f *fakeInviteMeta) AcceptInvitation(_ context.Context, token string, userID domain.UserID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invitations {
		if inv.Token == token {
			if inv.AcceptedAt != nil || inv.RevokedAt != nil || inv.ExpiresAt.Before(at) {
				return domain.ErrNotFound
			}
			t := at
			inv.AcceptedAt = &t
			uid := userID
			inv.AcceptedBy = &uid
			// Insert membership.
			f.memberships = append(f.memberships, domain.Membership{
				OrgID:    inv.OrgID,
				UserID:   userID,
				Role:     inv.Role,
				JoinedAt: at,
				Source:   "invitation",
			})
			return nil
		}
	}
	return domain.ErrNotFound
}

func (f *fakeInviteMeta) GetUserByEmail(_ context.Context, email string) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.usersByEmail[strings.ToLower(email)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (f *fakeInviteMeta) CreateUser(_ context.Context, u *domain.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *u
	f.users[u.ID] = &cp
	f.usersByEmail[strings.ToLower(u.Email)] = &cp
	return nil
}

func (f *fakeInviteMeta) CreateSession(_ context.Context, s *domain.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *s
	f.sessions = append(f.sessions, &cp)
	return nil
}

// helpers

func (f *fakeInviteMeta) addUser(id domain.UserID, email string) *domain.User {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := &domain.User{ID: id, Email: email, CreatedAt: time.Now()}
	f.users[id] = u
	f.usersByEmail[strings.ToLower(email)] = u
	return u
}

func (f *fakeInviteMeta) addInvitation(inv *domain.Invitation) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *inv
	f.invitations = append(f.invitations, &cp)
}

func (f *fakeInviteMeta) findInvitationByToken(token string) *domain.Invitation {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invitations {
		if inv.Token == token {
			cp := *inv
			return &cp
		}
	}
	return nil
}

func (f *fakeInviteMeta) listMemberships() []domain.Membership {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.Membership, len(f.memberships))
	copy(out, f.memberships)
	return out
}

func (f *fakeInviteMeta) countUsers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.users)
}

// buildInviteHandler assembles a handler with fake templates suitable for unit tests.
func buildInviteHandler(meta *fakeInviteMeta) *InviteHandler {
	signer := auth.NewSigner([]byte("test-secret-key-that-is-long-enough"))
	return NewInviteHandler(meta, signer, buildTestInviteTemplates(), 24*time.Hour)
}

// buildTestInviteTemplates returns minimal templates for test assertions.
func buildTestInviteTemplates() map[string]*template.Template {
	const baseHTML = `{{define "base"}}<!DOCTYPE html><html><body>{{block "content" .}}{{end}}</body></html>{{end}}`
	const inviteHTML = `{{define "title"}}Accept Invitation{{end}}
{{define "content"}}
{{if .Error}}<div class="error">{{.Error}}</div>{{end}}
{{if not .Error}}
<p>Join {{.OrgID}} as {{.Role}} ({{.Email}})</p>
<form method="POST" action="/invite/accept">
<input type="hidden" name="token" value="{{.Token}}">
{{if not .ExistingUser}}<label>Display name (optional)<input name="display_name" placeholder="{{.EmailLocalPart}}"></label>{{end}}
<button>{{if .ExistingUser}}Continue{{else}}Accept invitation{{end}}</button>
</form>
{{end}}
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
		"invite_accept": mkTmpl(inviteHTML),
	}
}

// makeInvitation builds a valid pending invitation for the given org/email/role.
func makeInvitation(orgID domain.OrgID, email, role, token string) *domain.Invitation {
	return &domain.Invitation{
		ID:        domain.InvitationID("inv_test_" + token),
		OrgID:     orgID,
		Email:     email,
		Role:      role,
		Token:     token,
		InvitedBy: "u_admin",
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	}
}

// --- Tests ---

func TestInvite_ShowValidUnknownEmail(t *testing.T) {
	meta := newFakeInviteMeta()
	inv := makeInvitation("org_acme", "alice@example.com", "responder", "tok_alice_1")
	meta.addInvitation(inv)

	h := buildInviteHandler(meta)
	req := httptest.NewRequest(http.MethodGet, "/invite/accept?token=tok_alice_1", nil)
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Display name (optional)") {
		t.Error("expected display name input for new user")
	}
	if !strings.Contains(body, "responder") {
		t.Error("expected role 'responder' in body")
	}
	if !strings.Contains(body, "org_acme") {
		t.Error("expected org 'org_acme' in body")
	}
	if !strings.Contains(body, "alice@example.com") {
		t.Error("expected email 'alice@example.com' in body")
	}
}

func TestInvite_ShowExistingUser(t *testing.T) {
	meta := newFakeInviteMeta()
	meta.addUser("u_alice", "alice@example.com")
	inv := makeInvitation("org_acme", "alice@example.com", "admin", "tok_alice_2")
	meta.addInvitation(inv)

	h := buildInviteHandler(meta)
	req := httptest.NewRequest(http.MethodGet, "/invite/accept?token=tok_alice_2", nil)
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Continue") {
		t.Error("expected 'Continue' button for existing user")
	}
	if strings.Contains(body, "Display name (optional)") {
		t.Error("should not show display name input for existing user")
	}
}

func TestInvite_ShowExpired(t *testing.T) {
	meta := newFakeInviteMeta()
	expired := &domain.Invitation{
		ID:        "inv_expired",
		OrgID:     "org_acme",
		Email:     "alice@example.com",
		Role:      "viewer",
		Token:     "tok_expired",
		InvitedBy: "u_admin",
		CreatedAt: time.Now().UTC().Add(-48 * time.Hour),
		ExpiresAt: time.Now().UTC().Add(-1 * time.Hour), // expired 1h ago
	}
	meta.addInvitation(expired)

	h := buildInviteHandler(meta)
	req := httptest.NewRequest(http.MethodGet, "/invite/accept?token=tok_expired", nil)
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "expired") {
		t.Errorf("expected 'expired' in error message, got: %s", body)
	}
	if strings.Contains(body, "Accept invitation") || strings.Contains(body, "Continue") {
		t.Error("should not show submit button for expired invitation")
	}
}

func TestInvite_AcceptNewUser(t *testing.T) {
	meta := newFakeInviteMeta()
	inv := makeInvitation("org_acme", "alice@example.com", "responder", "tok_alice_3")
	meta.addInvitation(inv)

	h := buildInviteHandler(meta)
	form := url.Values{"token": {"tok_alice_3"}, "display_name": {"Alice"}}
	req := httptest.NewRequest(http.MethodPost, "/invite/accept",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Accept(rec, req)

	// Expect 303 redirect to /.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("want 303, got %d: %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Errorf("redirect location: want /, got %s", loc)
	}

	// Session cookie set.
	cookies := rec.Result().Cookies()
	var sessCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "sess" {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil {
		t.Fatal("expected Set-Cookie: sess=... in response")
	}

	// User created with email and nil password.
	u, err := meta.GetUserByEmail(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("user should have been created: %v", err)
	}
	if u.PasswordHash != nil {
		t.Error("new invite user should have nil password (magic-link only)")
	}

	// Membership created.
	ms := meta.listMemberships()
	if len(ms) != 1 {
		t.Fatalf("want 1 membership, got %d", len(ms))
	}
	if ms[0].Source != "invitation" {
		t.Errorf("membership source: want 'invitation', got %q", ms[0].Source)
	}
	if ms[0].Role != "responder" {
		t.Errorf("membership role: want 'responder', got %q", ms[0].Role)
	}

	// Invitation marked accepted.
	accepted := meta.findInvitationByToken("tok_alice_3")
	if accepted == nil || accepted.AcceptedAt == nil {
		t.Error("invitation should be marked accepted")
	}
}

func TestInvite_AcceptExistingUser(t *testing.T) {
	meta := newFakeInviteMeta()
	meta.addUser("u_alice_existing", "alice@example.com")
	inv := makeInvitation("org_acme", "alice@example.com", "viewer", "tok_alice_4")
	meta.addInvitation(inv)

	initialUserCount := meta.countUsers()

	h := buildInviteHandler(meta)
	form := url.Values{"token": {"tok_alice_4"}}
	req := httptest.NewRequest(http.MethodPost, "/invite/accept",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Accept(rec, req)

	// Expect 303 redirect.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("want 303, got %d: %s", rec.Code, rec.Body.String())
	}

	// No new user created.
	if meta.countUsers() != initialUserCount {
		t.Errorf("no new user should be created for existing user: before=%d after=%d",
			initialUserCount, meta.countUsers())
	}

	// Membership created.
	ms := meta.listMemberships()
	if len(ms) != 1 {
		t.Fatalf("want 1 membership, got %d", len(ms))
	}
	if ms[0].UserID != "u_alice_existing" {
		t.Errorf("membership user: want u_alice_existing, got %s", ms[0].UserID)
	}

	// Session cookie set.
	cookies := rec.Result().Cookies()
	var found bool
	for _, c := range cookies {
		if c.Name == "sess" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected Set-Cookie: sess=... in response")
	}
}

func TestInvite_AcceptRevokedReturnsError(t *testing.T) {
	meta := newFakeInviteMeta()
	revokedAt := time.Now().UTC().Add(-1 * time.Hour)
	revoked := &domain.Invitation{
		ID:        "inv_revoked",
		OrgID:     "org_acme",
		Email:     "alice@example.com",
		Role:      "responder",
		Token:     "tok_revoked",
		InvitedBy: "u_admin",
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
		ExpiresAt: time.Now().UTC().Add(5 * 24 * time.Hour),
		RevokedAt: &revokedAt,
	}
	meta.addInvitation(revoked)

	h := buildInviteHandler(meta)
	form := url.Values{"token": {"tok_revoked"}}
	req := httptest.NewRequest(http.MethodPost, "/invite/accept",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Accept(rec, req)

	// Should return 200 with error message (not a redirect).
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200 with error, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "revoked") {
		t.Errorf("expected 'revoked' error message, got: %s", body)
	}

	// No session cookie set.
	cookies := rec.Result().Cookies()
	for _, c := range cookies {
		if c.Name == "sess" {
			t.Error("should not set session cookie for revoked invitation")
		}
	}

	// No membership created.
	ms := meta.listMemberships()
	if len(ms) != 0 {
		t.Errorf("no membership should be created for revoked invitation, got %d", len(ms))
	}
}
