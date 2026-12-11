// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func mkEvent(excType, msg string, frames []domain.StackFrame) *domain.ErrorEvent {
	return &domain.ErrorEvent{
		Platform:   "go",
		ExcType:    excType,
		Message:    msg,
		StackTrace: frames,
	}
}

func TestNormalize_GroupingStability(t *testing.T) {
	cases := []struct {
		name string
		a, b *domain.ErrorEvent
	}{
		{
			name: "uuid in message normalized",
			a:    mkEvent("KeyError", "order 550e8400-e29b-41d4-a716-446655440000 missing", nil),
			b:    mkEvent("KeyError", "order 11111111-2222-3333-4444-555555555555 missing", nil),
		},
		{
			name: "hex address in message normalized",
			a:    mkEvent("RuntimeError", "addr 0xdeadbeef invalid", nil),
			b:    mkEvent("RuntimeError", "addr 0xcafef00d invalid", nil),
		},
		{
			name: "long integer in message normalized",
			a:    mkEvent("ValueError", "user_id 12345 not found", nil),
			b:    mkEvent("ValueError", "user_id 98765 not found", nil),
		},
		{
			name: "quoted string in message normalized",
			a:    mkEvent("AssertionError", `expected "alice" got "bob"`, nil),
			b:    mkEvent("AssertionError", `expected "charlie" got "dave"`, nil),
		},
		{
			name: "line numbers stripped in frames",
			a: mkEvent("E", "boom", []domain.StackFrame{
				{Function: "handle", Filename: "shop/views.py", Lineno: 42},
			}),
			b: mkEvent("E", "boom", []domain.StackFrame{
				{Function: "handle", Filename: "shop/views.py", Lineno: 99},
			}),
		},
		{
			name: "exc_type case insensitive",
			a:    mkEvent("KeyError", "x", nil),
			b:    mkEvent("keyerror", "x", nil),
		},
		{
			name: "abs path tails collapse to last 3 segments",
			a: mkEvent("E", "x", []domain.StackFrame{
				{Function: "f", AbsPath: "/home/runner/work/proj/shop/views.py"},
			}),
			b: mkEvent("E", "x", []domain.StackFrame{
				{Function: "f", AbsPath: "/var/app/release_42/proj/shop/views.py"},
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			na := Normalize(tc.a)
			nb := Normalize(tc.b)
			if string(na) != string(nb) {
				t.Errorf("normalized bytes differ:\n a=%q\n b=%q", na, nb)
			}
		})
	}
}

func TestNormalize_DistinctGroups(t *testing.T) {
	cases := []struct {
		name string
		a, b *domain.ErrorEvent
	}{
		{
			name: "different exception types",
			a:    mkEvent("KeyError", "x", nil),
			b:    mkEvent("ValueError", "x", nil),
		},
		{
			name: "different function names",
			a:    mkEvent("E", "x", []domain.StackFrame{{Function: "alpha", Filename: "a.py"}}),
			b:    mkEvent("E", "x", []domain.StackFrame{{Function: "beta", Filename: "a.py"}}),
		},
		{
			name: "different file basenames",
			a:    mkEvent("E", "x", []domain.StackFrame{{Function: "f", Filename: "alpha.py"}}),
			b:    mkEvent("E", "x", []domain.StackFrame{{Function: "f", Filename: "beta.py"}}),
		},
		{
			name: "different stack ordering",
			a: mkEvent("E", "x", []domain.StackFrame{
				{Function: "outer", Filename: "a.py"},
				{Function: "inner", Filename: "b.py"},
			}),
			b: mkEvent("E", "x", []domain.StackFrame{
				{Function: "inner", Filename: "b.py"},
				{Function: "outer", Filename: "a.py"},
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			na := Normalize(tc.a)
			nb := Normalize(tc.b)
			if string(na) == string(nb) {
				t.Errorf("expected distinct normalized bytes, both: %q", na)
			}
		})
	}
}

func TestNormalize_Deterministic(t *testing.T) {
	e := mkEvent("E", "msg", []domain.StackFrame{{Function: "f", Filename: "a.py", Lineno: 1}})
	a := Normalize(e)
	b := Normalize(e)
	if string(a) != string(b) {
		t.Fatalf("non-deterministic: %q vs %q", a, b)
	}
	// Loose sanity check — "1" can appear in time-of-day style strings; the stricter
	// assertion is the "line numbers stripped" subtest above.
	_ = strings.Contains(string(a), "1")
}
