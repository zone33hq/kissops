// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

// fakeMetaMagic is a minimal in-memory MagicMetaStore used in unit tests.
type fakeMetaMagic struct {
	mu sync.Mutex

	users    map[string]*domain.User // email → user
	sessions []*domain.Session
	links    map[string]*domain.MagicLink // token → link

	createLinkCalls int
}

func newFakeMeta() *fakeMetaMagic {
	return &fakeMetaMagic{
		users: map[string]*domain.User{},
		links: map[string]*domain.MagicLink{},
	}
}

func (f *fakeMetaMagic) addUser(u *domain.User) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[u.Email] = u
}

func (f *fakeMetaMagic) GetUserByEmail(_ context.Context, email string) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[email]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return u, nil
}

func (f *fakeMetaMagic) CreateSession(_ context.Context, s *domain.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = append(f.sessions, s)
	return nil
}

func (f *fakeMetaMagic) CreateMagicLink(_ context.Context, m *domain.MagicLink) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createLinkCalls++
	cp := *m
	f.links[m.Token] = &cp
	return nil
}

func (f *fakeMetaMagic) ConsumeMagicLink(_ context.Context, token string, at time.Time) (*domain.MagicLink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	link, ok := f.links[token]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if link.ConsumedAt != nil {
		return nil, domain.ErrNotFound
	}
	if !at.Before(link.ExpiresAt) {
		return nil, domain.ErrNotFound
	}
	now := at
	link.ConsumedAt = &now
	return link, nil
}

func newTestMagicHandler(meta *fakeMetaMagic) *MagicHandler {
	smtp := notify.New(notify.SMTPConfig{}) // no-op: Host is empty
	signer := NewSigner([]byte("test-secret-key-that-is-32bytes!!"))
	h := NewMagicHandler(meta, smtp, signer, "http://localhost:8080", 14*24*time.Hour)
	// Run the send synchronously so test assertions never race it; the real
	// default (go f()) is exercised explicitly by
	// TestMagic_KnownAddressRespondsBeforeSMTPSendCompletes.
	h.spawn = func(f func()) { f() }
	return h
}

func postMagicRequest(t *testing.T, h *MagicHandler, email string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"email": {email}}
	req := httptest.NewRequest(http.MethodPost, "/login/magic", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.Request(rr, req)
	return rr
}

// TestMagic_RateLimit: the 6th request with the same email must not create a
// magic_link row, and must be refused with 429.
func TestMagic_RateLimit(t *testing.T) {
	meta := newFakeMeta()
	meta.addUser(&domain.User{ID: domain.UserID("user_rl"), Email: "user@example.com", CreatedAt: time.Now().UTC()})
	h := newTestMagicHandler(meta)

	for i := 0; i < 5; i++ {
		rr := postMagicRequest(t, h, "user@example.com")
		if rr.Code != http.StatusOK {
			t.Fatalf("request %d: want 200 got %d", i+1, rr.Code)
		}
	}
	// 6th request: rate-limited — 429, and no new DB row.
	meta.mu.Lock()
	before := meta.createLinkCalls
	meta.mu.Unlock()

	rr := postMagicRequest(t, h, "user@example.com")
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("6th request: want 429 got %d", rr.Code)
	}
	meta.mu.Lock()
	after := meta.createLinkCalls
	meta.mu.Unlock()

	if after != before {
		t.Fatalf("rate-limited request should not call CreateMagicLink; before=%d after=%d", before, after)
	}
}

// TestMagic_UnknownAddressSendsNothing: an address with no account gets the
// same 200 page and no mail — the handler must not create a magic link or
// call the SMTP sender for a stranger.
func TestMagic_UnknownAddressSendsNothing(t *testing.T) {
	meta := newFakeMeta() // has no users
	h := newTestMagicHandler(meta)
	sent := 0
	h.smtp = notify.New(notify.SMTPConfig{Host: "smtp.test", Port: 25}).WithSendMail(
		func(string, smtp.Auth, string, []string, []byte) error { sent++; return nil })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login/magic", strings.NewReader("email=nobody@example.com"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.Request(rec, req)
	if rec.Code != http.StatusOK || sent != 0 || len(meta.links) != 0 {
		t.Fatalf("status=%d sent=%d links=%d; want 200, 0, 0", rec.Code, sent, len(meta.links))
	}
}

// TestMagic_KnownAndUnknownAddressGetIdenticalResponse pins that the response
// does not reveal account existence: two handlers, one whose meta store has
// the address registered and one where it does not, must produce the exact
// same status and body bytes for a request naming the same address. The
// confirmation page only ever substitutes the submitted email into the
// template, so using the same email string on both sides is what makes byte
// equality a real assertion rather than a coincidence of two similar strings.
func TestMagic_KnownAndUnknownAddressGetIdenticalResponse(t *testing.T) {
	const email = "match@example.com"

	knownMeta := newFakeMeta()
	knownMeta.addUser(&domain.User{ID: domain.UserID("user_known"), Email: email, CreatedAt: time.Now().UTC()})
	knownRR := postMagicRequest(t, newTestMagicHandler(knownMeta), email)

	unknownRR := postMagicRequest(t, newTestMagicHandler(newFakeMeta()), email)

	if knownRR.Code != http.StatusOK || unknownRR.Code != http.StatusOK {
		t.Fatalf("want both 200, got known=%d unknown=%d", knownRR.Code, unknownRR.Code)
	}
	if knownRR.Body.String() != unknownRR.Body.String() {
		t.Fatalf("responses differ:\nknown:   %s\nunknown: %s", knownRR.Body.String(), unknownRR.Body.String())
	}
}

// TestMagic_KnownAddressRespondsBeforeSMTPSendCompletes pins the fix for the
// response-time account oracle: with spawn running for real (a goroutine,
// the NewMagicHandler default) and a SendMail that blocks until the test
// releases it, Request must still answer with the sent page immediately
// rather than waiting on the SMTP round trip.
func TestMagic_KnownAddressRespondsBeforeSMTPSendCompletes(t *testing.T) {
	meta := newFakeMeta()
	meta.addUser(&domain.User{ID: domain.UserID("user_slow"), Email: "slow@example.com", CreatedAt: time.Now().UTC()})

	h := newTestMagicHandler(meta)
	h.spawn = func(f func()) { go f() }

	release := make(chan struct{})
	h.smtp = notify.New(notify.SMTPConfig{Host: "smtp.test", Port: 25}).WithSendMail(
		func(string, smtp.Auth, string, []string, []byte) error {
			<-release
			return nil
		})

	rr := postMagicRequest(t, h, "slow@example.com")
	if rr.Code != http.StatusOK {
		t.Fatalf("want 200 got %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "Check your inbox") {
		t.Fatalf("want the sent page, got %q", rr.Body.String())
	}
	close(release)
}

// TestMagic_ConsumeIssuesSession: consuming a valid token sets the sess cookie
// and redirects to /.
func TestMagic_ConsumeIssuesSession(t *testing.T) {
	meta := newFakeMeta()
	userID := domain.UserID("user_1")
	meta.addUser(&domain.User{ID: userID, Email: "alice@example.com", CreatedAt: time.Now().UTC()})

	h := newTestMagicHandler(meta)

	// Pre-insert a valid magic link.
	now := time.Now().UTC()
	tok := "valid_token_abc123"
	meta.mu.Lock()
	meta.links[tok] = &domain.MagicLink{
		Token:     tok,
		Email:     "alice@example.com",
		UserID:    &userID,
		CreatedAt: now,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	meta.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/login/magic/"+tok, nil)
	// Simulate PathValue — Go 1.22+ stdlib mux sets this; for tests we set it manually.
	req.SetPathValue("token", tok)
	rr := httptest.NewRecorder()
	h.Consume(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("want 303 got %d", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if loc != "/" {
		t.Fatalf("want redirect to / got %q", loc)
	}

	// Check that a sess cookie was set.
	var sessCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == "sess" {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil {
		t.Fatal("expected sess cookie in response, got none")
		return
	}
	if sessCookie.Value == "" {
		t.Fatal("sess cookie value is empty")
	}

	// Verify the session was persisted.
	meta.mu.Lock()
	sessCount := len(meta.sessions)
	meta.mu.Unlock()
	if sessCount != 1 {
		t.Fatalf("expected 1 session in store, got %d", sessCount)
	}
}

// TestMagic_ConsumeReplayDenied: a token whose consumed_at is already set must
// redirect to /login?error=link_invalid and not set a session cookie.
func TestMagic_ConsumeReplayDenied(t *testing.T) {
	meta := newFakeMeta()
	h := newTestMagicHandler(meta)

	now := time.Now().UTC()
	tok := "already_consumed_tok"
	already := now.Add(-1 * time.Minute)
	userID := domain.UserID("user_2")
	meta.mu.Lock()
	meta.links[tok] = &domain.MagicLink{
		Token:      tok,
		Email:      "bob@example.com",
		UserID:     &userID,
		CreatedAt:  now.Add(-5 * time.Minute),
		ExpiresAt:  now.Add(10 * time.Minute),
		ConsumedAt: &already,
	}
	meta.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/login/magic/"+tok, nil)
	req.SetPathValue("token", tok)
	rr := httptest.NewRecorder()
	h.Consume(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("want 303 got %d", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.Contains(loc, "/login?error=link_invalid") {
		t.Fatalf("want redirect to /login?error=link_invalid got %q", loc)
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "sess" {
			t.Fatal("should not set sess cookie on replay denial")
		}
	}
}

// TestMagic_ConsumeExpired: an expired token must redirect to /login?error=link_invalid.
func TestMagic_ConsumeExpired(t *testing.T) {
	meta := newFakeMeta()
	h := newTestMagicHandler(meta)

	now := time.Now().UTC()
	tok := "expired_tok_xyz"
	userID := domain.UserID("user_3")
	meta.mu.Lock()
	meta.links[tok] = &domain.MagicLink{
		Token:     tok,
		Email:     "carol@example.com",
		UserID:    &userID,
		CreatedAt: now.Add(-20 * time.Minute),
		ExpiresAt: now.Add(-1 * time.Minute), // already expired
	}
	meta.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/login/magic/"+tok, nil)
	req.SetPathValue("token", tok)
	rr := httptest.NewRecorder()
	h.Consume(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("want 303 got %d", rr.Code)
	}
	loc := rr.Header().Get("Location")
	if !strings.Contains(loc, "/login?error=link_invalid") {
		t.Fatalf("want redirect to /login?error=link_invalid got %q", loc)
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "sess" {
			t.Fatal("should not set sess cookie on expired token")
		}
	}
}

// TestMagic_RateLimit_DifferentEmails: rate limit is per-email, so different
// emails each get their own bucket.
func TestMagic_RateLimit_DifferentEmails(t *testing.T) {
	meta := newFakeMeta()
	meta.addUser(&domain.User{ID: domain.UserID("user_a"), Email: "a@example.com", CreatedAt: time.Now().UTC()})
	meta.addUser(&domain.User{ID: domain.UserID("user_b"), Email: "b@example.com", CreatedAt: time.Now().UTC()})
	h := newTestMagicHandler(meta)

	// Exhaust the limit for email A.
	for i := 0; i < 5; i++ {
		postMagicRequest(t, h, "a@example.com")
	}

	// Email B should still be allowed and create a row.
	meta.mu.Lock()
	before := meta.createLinkCalls
	meta.mu.Unlock()

	postMagicRequest(t, h, "b@example.com")

	meta.mu.Lock()
	after := meta.createLinkCalls
	meta.mu.Unlock()

	if after != before+1 {
		t.Fatalf("b@example.com should have created a link; before=%d after=%d", before, after)
	}
}

// Verify that fakeMetaMagic implements MagicMetaStore at compile time.
var _ MagicMetaStore = (*fakeMetaMagic)(nil)

// Verify errors package is used (avoids import lint).
var _ = errors.New
