// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/mail"
	"strings"

	"github.com/zone33hq/kissops/internal/domain"
)

// RenameUserEmail changes a user's email address. Idempotent: if no user
// has the old email but one already has the new email, returns nil with a
// "nothing to do" log line. Returns an error if the new email is taken by
// a different user, or if the new address is not a valid mailbox.
//
// Sessions remain valid across the rename (sessions are keyed by user_id,
// not email). Future logins must use the new address.
func RenameUserEmail(ctx context.Context, meta domain.MetaStore, oldEmail, newEmail string) error {
	oldEmail = strings.ToLower(strings.TrimSpace(oldEmail))
	newEmail = strings.ToLower(strings.TrimSpace(newEmail))
	if oldEmail == "" || newEmail == "" {
		return fmt.Errorf("rename: both addresses required")
	}
	if oldEmail == newEmail {
		log.Printf("rename: %s == %s, nothing to do", oldEmail, newEmail)
		return nil
	}
	if _, err := mail.ParseAddress(newEmail); err != nil {
		return fmt.Errorf("rename: invalid target email %q: %w", newEmail, err)
	}

	user, err := meta.GetUserByEmail(ctx, oldEmail)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			// Idempotent path: was the rename already applied?
			if u, gerr := meta.GetUserByEmail(ctx, newEmail); gerr == nil && u != nil {
				log.Printf("rename: %s already renamed to %s (user_id=%s) — nothing to do", oldEmail, newEmail, u.ID)
				return nil
			}
			return fmt.Errorf("rename: no user with email %q", oldEmail)
		}
		return fmt.Errorf("rename: lookup %q: %w", oldEmail, err)
	}

	// Reject if the new email belongs to a different user.
	if existing, gerr := meta.GetUserByEmail(ctx, newEmail); gerr == nil && existing != nil && existing.ID != user.ID {
		return fmt.Errorf("rename: %q is already taken by user_id=%s", newEmail, existing.ID)
	}

	if err := meta.UpdateUserEmail(ctx, user.ID, newEmail); err != nil {
		return fmt.Errorf("rename: update %s → %s: %w", oldEmail, newEmail, err)
	}
	log.Printf("rename: user_id=%s email %s → %s", user.ID, oldEmail, newEmail)
	return nil
}
