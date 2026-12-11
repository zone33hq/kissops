// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

type APIKeyID string

// APIKey is a long-lived, org-scoped bearer credential for machine-to-machine
// access to the management API (the `kissops-cli` / CI). Only the SHA-256 hash
// of the plaintext is stored; the plaintext (format "kops_<random>") is shown
// to the user exactly once at creation time.
type APIKey struct {
	ID         APIKeyID
	OrgID      OrgID
	Name       string
	Prefix     string // first chars of the plaintext, for display in lists
	Hash       string // hex(sha256(plaintext))
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// HashAPIKey is the canonical one-way hash used both when minting a key and
// when authenticating a presented token. Hex-encoded SHA-256.
func HashAPIKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// HashSessionToken is the one-way hash a session is stored under: the cookie
// carries the plaintext, the sessions table only its hex SHA-256, so a copy of
// the database does not hand out live sessions.
func HashSessionToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}
