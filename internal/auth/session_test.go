// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import "testing"

func TestSignAndVerifyCookie(t *testing.T) {
	secret := []byte("super-secret-32-byte-key-1234567890")
	s := NewSigner(secret)
	val := "sess_abc"
	signed := s.Sign(val)
	got, ok := s.Verify(signed)
	if !ok {
		t.Fatalf("Verify rejected our own signed value: %q", signed)
	}
	if got != val {
		t.Fatalf("Verify: want %q got %q", val, got)
	}
}

func TestVerifyRejectsTamper(t *testing.T) {
	s := NewSigner([]byte("k"))
	signed := s.Sign("sess_abc")
	corrupt := signed[:len(signed)-1] + "X"
	if _, ok := s.Verify(corrupt); ok {
		t.Fatalf("Verify accepted tampered value")
	}
}

func TestVerifyRejectsForeignSignature(t *testing.T) {
	a := NewSigner([]byte("k1"))
	b := NewSigner([]byte("k2"))
	signed := a.Sign("sess_abc")
	if _, ok := b.Verify(signed); ok {
		t.Fatalf("Verify accepted foreign signature")
	}
}
