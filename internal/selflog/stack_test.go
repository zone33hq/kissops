// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"runtime"
	"strings"
	"testing"
)

func here() Stack {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(1, pcs)
	return Stack(pcs[:n])
}

func TestStackRendersShortChain(t *testing.T) {
	got := here().LogValue().String()
	if !strings.Contains(got, "selflog.here (stack_test.go:") {
		t.Fatalf("stack = %q, want it to start at selflog.here with file:line", got)
	}
	if strings.Contains(got, "runtime.") {
		t.Fatalf("stack = %q, runtime frames must be skipped", got)
	}
	if n := strings.Count(got, " < ") + 1; n > 5 {
		t.Fatalf("%d frames rendered, want at most 5", n)
	}
}

func TestStackNilIsEmpty(t *testing.T) {
	if got := Stack(nil).LogValue().String(); got != "" {
		t.Fatalf("Stack(nil).LogValue() = %q, want empty", got)
	}
}
