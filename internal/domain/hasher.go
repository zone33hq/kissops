// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

// Hasher computes the canonical group key for an ErrorEvent.
// The implementation lives in internal/grouping. The interface is here
// so callers depend on domain, not on the concrete package.
type Hasher interface {
	HashError(e *ErrorEvent) string // returns hex SHA256 of normalized payload
}
