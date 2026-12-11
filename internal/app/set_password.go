// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/zone33hq/kissops/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

// SetUserPassword resets a user's bcrypt-hashed password by email lookup.
// Used by the `kissops set-password EMAIL PASSWORD` admin CLI
// path to recover/rotate credentials from outside the web UI. Sessions
// remain valid (keyed by user_id); future logins must use the new pass.
//
// Returns an error if the user does not exist, if the password is too
// short, or if bcrypt/hashing fails.
func SetUserPassword(ctx context.Context, meta domain.MetaStore, email, plaintext string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return fmt.Errorf("set-password: email required")
	}
	if len(plaintext) < 8 {
		return fmt.Errorf("set-password: password must be at least 8 characters")
	}

	user, err := meta.GetUserByEmail(ctx, email)
	if err != nil {
		return fmt.Errorf("set-password: lookup %q: %w", email, err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(plaintext), 12)
	if err != nil {
		return fmt.Errorf("set-password: bcrypt: %w", err)
	}
	if err := meta.UpdateUserPasswordHash(ctx, user.ID, hash); err != nil {
		return fmt.Errorf("set-password: update %s: %w", email, err)
	}
	log.Printf("set-password: updated user_id=%s email=%s", user.ID, email)
	return nil
}
