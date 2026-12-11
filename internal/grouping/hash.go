// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/zone33hq/kissops/internal/domain"
)

type Hasher struct{}

func NewHasher() *Hasher { return &Hasher{} }

// HashError returns the lowercase hex SHA256 of the canonical normalized payload.
func (h *Hasher) HashError(e *domain.ErrorEvent) string {
	sum := sha256.Sum256(Normalize(e))
	return hex.EncodeToString(sum[:])
}

// Compile-time check.
var _ domain.Hasher = (*Hasher)(nil)
