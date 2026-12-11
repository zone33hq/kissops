// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestHasher_StableHex(t *testing.T) {
	h := NewHasher()
	e := mkEvent("E", "msg", []domain.StackFrame{{Function: "f", Filename: "a.py", Lineno: 1}})
	a := h.HashError(e)
	b := h.HashError(e)
	if a != b {
		t.Fatalf("non-deterministic: %s vs %s", a, b)
	}
	if len(a) != 64 {
		t.Fatalf("want 64 hex chars (SHA256), got %d: %q", len(a), a)
	}
}

func TestHasher_SameNormalizedBytesSameHash(t *testing.T) {
	h := NewHasher()
	a := mkEvent("KeyError", "order 550e8400-e29b-41d4-a716-446655440000 missing", nil)
	b := mkEvent("KeyError", "order 11111111-2222-3333-4444-555555555555 missing", nil)
	if h.HashError(a) != h.HashError(b) {
		t.Fatalf("UUIDs in message must not affect hash")
	}
}

func TestHasher_DifferentExcDifferentHash(t *testing.T) {
	h := NewHasher()
	a := mkEvent("KeyError", "x", nil)
	b := mkEvent("ValueError", "x", nil)
	if h.HashError(a) == h.HashError(b) {
		t.Fatalf("different ExcType must change hash")
	}
}
