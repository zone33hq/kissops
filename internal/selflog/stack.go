// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
)

// Stack carries a call stack as program counters, for a log line whose call
// site is not where the trouble happened: a recovered panic is logged by the
// middleware, but the stack that matters is the panicking one. Humans (stderr,
// the instance error log) see a short chain; internal/selfreport reads the
// PCs themselves to send real frames (spec I12/I13).
type Stack []uintptr

// LogValue renders at most five non-runtime frames, innermost first.
func (s Stack) LogValue() slog.Value {
	frames := runtime.CallersFrames(s)
	var parts []string
	for len(parts) < 5 {
		f, more := frames.Next()
		if f.Function != "" && !strings.HasPrefix(f.Function, "runtime.") {
			parts = append(parts, fmt.Sprintf("%s (%s:%d)", shortFunc(f.Function), filepath.Base(f.File), f.Line))
		}
		if !more {
			break
		}
	}
	return slog.StringValue(strings.Join(parts, " < "))
}

// shortFunc drops the import path: "github.com/x/y/internal/app.(*S).M" → "app.(*S).M".
func shortFunc(fn string) string {
	if i := strings.LastIndex(fn, "/"); i >= 0 {
		return fn[i+1:]
	}
	return fn
}
