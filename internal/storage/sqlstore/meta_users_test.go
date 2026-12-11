// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func mustOrg(t *testing.T, s *MetaStore) domain.OrgID {
	t.Helper()
	o := &domain.Org{ID: "org_1", Name: "Test", Plan: "self_hosted", CreatedAt: time.Now().UTC()}
	if err := s.CreateOrg(context.Background(), o); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	return o.ID
}

func TestCreateAndGetUser(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	u := &domain.User{ID: "u_1", Email: "a@b.co", PasswordHash: []byte("hash"), CreatedAt: now}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	got, err := s.GetUserByEmail(ctx, "a@b.co")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if got.ID != "u_1" || string(got.PasswordHash) != "hash" {
		t.Fatalf("unexpected user: %+v", got)
	}
	got2, err := s.GetUserByID(ctx, "u_1")
	if err != nil || got2.Email != "a@b.co" {
		t.Fatalf("GetUserByID: %v / %+v", err, got2)
	}
}

func TestGetUserByEmail_NotFound(t *testing.T) {
	s, _ := newTestStore(t)
	_, err := s.GetUserByEmail(context.Background(), "missing@x.com")
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestSessionLifecycle(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)
	if err := s.CreateUser(ctx, &domain.User{ID: "u_1", Email: "a@b.co", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	sess := &domain.Session{
		Token:     "sess_token_xyz",
		UserID:    "u_1",
		CreatedAt: now,
		ExpiresAt: now.Add(24 * time.Hour),
		UserAgent: "curl",
		IP:        "127.0.0.1",
	}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	got, err := s.LookupSession(ctx, "sess_token_xyz")
	if err != nil {
		t.Fatalf("LookupSession: %v", err)
	}
	if got.UserID != "u_1" {
		t.Fatalf("wrong user: %s", got.UserID)
	}
	if got.Token != "sess_token_xyz" {
		t.Fatalf("LookupSession returned token %q, want the presented one", got.Token)
	}
	if err := s.RevokeSession(ctx, "sess_token_xyz"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, err := s.LookupSession(ctx, "sess_token_xyz"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("want ErrNotFound after revoke, got %v", err)
	}
}

// The sessions table holds only the SHA-256 of a token: a copy of the database
// must not be enough to ride a live session.
func TestSession_StoredHashedNotPlaintext(t *testing.T) {
	s, db := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)
	if err := s.CreateUser(ctx, &domain.User{ID: "u_1", Email: "a@b.co", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	now := time.Now().UTC()
	if err := s.CreateSession(ctx, &domain.Session{
		Token: "plain_session_token", UserID: "u_1", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	var stored string
	if err := db.Raw().QueryRowContext(ctx, `SELECT token_hash FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "plain_session_token" {
		t.Fatal("session token stored in plaintext")
	}
	if stored != domain.HashSessionToken("plain_session_token") {
		t.Fatalf("stored %q, want hex sha256 of the token", stored)
	}
	// Presenting the stored hash as a cookie must not authenticate.
	if _, err := s.LookupSession(ctx, stored); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("lookup by hash: want ErrNotFound, got %v", err)
	}
}
