// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Signer creates and verifies HMAC-SHA256 signed cookie payloads.
// Format: base64url(value) + "." + base64url(hmac)
type Signer struct {
	key []byte
	// Secure marks every cookie this signer issues as https-only. Set from
	// BASE_URL's scheme at wire time.
	Secure bool
}

func NewSigner(key []byte) *Signer {
	cp := make([]byte, len(key))
	copy(cp, key)
	return &Signer{key: cp}
}

func (s *Signer) Sign(value string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(value))
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString([]byte(value)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

// Verify returns the original value and true if the signature is valid,
// otherwise ("", false).
func (s *Signer) Verify(signed string) (string, bool) {
	parts := strings.SplitN(signed, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	val, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write(val)
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		return "", false
	}
	return string(val), true
}

// NewToken returns a 32-byte URL-safe random session token.
func NewToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// SessionStore is the narrow MetaStore subset needed to issue a session cookie.
type SessionStore interface {
	CreateSession(ctx context.Context, s *domain.Session) error
}

// IssueSessionCookie creates a session row in meta, signs the token, and
// writes the "sess" Set-Cookie header on w. Used by both the password login
// handler and the magic-link consume handler so the cookie semantics are
// identical in both code paths.
func IssueSessionCookie(ctx context.Context, w http.ResponseWriter, r *http.Request, meta SessionStore, signer *Signer, userID domain.UserID, ttl time.Duration) error {
	tok, err := NewToken()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	sess := &domain.Session{
		Token:     tok,
		UserID:    userID,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		UserAgent: r.UserAgent(),
		IP:        RequestIP(r),
	}
	if err := meta.CreateSession(ctx, sess); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "sess",
		Value:    signer.Sign(tok),
		Path:     "/",
		HttpOnly: true,
		Secure:   signer.Secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
	return nil
}
