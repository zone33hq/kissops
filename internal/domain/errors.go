// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "errors"

var (
	ErrNotFound       = errors.New("domain: not found")
	ErrAlreadyExists  = errors.New("domain: already exists")
	ErrNotImplemented = errors.New("domain: not implemented")

	// ErrAlertAlreadyTransitioned is returned by Ack/Resolve/Assign store methods
	// when the UPDATE's from-state guard matches zero rows — the alert is already
	// in (or past) the target state. Handlers surface this as a friendly "already
	// acked/resolved by X" inline message instead of a 500.
	ErrAlertAlreadyTransitioned = errors.New("domain: alert already transitioned")
)
