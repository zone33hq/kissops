// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

type User struct {
	ID           UserID
	Email        string
	PasswordHash []byte // bcrypt; nil if SSO-only or self-hosted bootstrap-via-env
	CreatedAt    time.Time
}

type Session struct {
	Token     string
	UserID    UserID
	CreatedAt time.Time
	ExpiresAt time.Time
	UserAgent string
	IP        string
}
