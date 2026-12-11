// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"log/slog"
	"sync/atomic"
)

// Reporter receives every Error-level record (I12), with its PC and its attrs
// qualified by the active WithGroup prefix the same way the stderr/sink paths
// see them, as a record it owns and may keep. Report must not block and must
// not log: it is called on the goroutine that logged, and logging from it
// would come straight back here.
type Reporter interface {
	Report(r slog.Record)
}

var reporter atomic.Pointer[Reporter]

// SetReporter installs the process-wide reporter; nil clears it.
func SetReporter(r Reporter) {
	if r == nil {
		reporter.Store(nil)
		return
	}
	reporter.Store(&r)
}

func currentReporter() Reporter {
	if p := reporter.Load(); p != nil {
		return *p
	}
	return nil
}
