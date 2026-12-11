// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/selflog"
	"github.com/zone33hq/kissops/internal/selfreport"
)

// selfRecordAt builds an Error-level slog.Record whose PC is the immediate
// caller of this function. Call it directly from the call site you want to
// test grouping against — through exactly one layer of indirection (a named
// wrapper function), never inline, or every caller would share one PC and
// look like the same site to internal/selfreport.framesOf.
func selfRecordAt(msg string, attrs ...any) slog.Record {
	var pcs [1]uintptr
	runtime.Callers(2, pcs[:])
	r := slog.NewRecord(time.Now(), slog.LevelError, msg, pcs[0])
	r.Add(attrs...)
	return r
}

// probeSiteA and probeSiteB are two distinct call sites logging the exact
// same message text. Two different *Report calls from probeSiteA (same
// line, different err attr) must land in the same group; a call from
// probeSiteB (a different line) must land in a different one.
func probeSiteA(err string) slog.Record {
	return selfRecordAt("probe: check failed", "err", err)
}

func probeSiteB() slog.Record {
	return selfRecordAt("probe: check failed")
}

// probePanicStack captures a call stack rooted at this function, the way
// internal/web/middleware.Recover captures the stack of a recovered panic.
// BuildEnvelope must use these frames (and this function's name ends up as
// the group's culprit), not wherever the record itself was built.
func probePanicStack() selflog.Stack {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(1, pcs)
	return selflog.Stack(pcs[:n])
}

// TestJourneySelfReportGroupsByCallSite posts selfreport.BuildEnvelope
// output through the real Sentry-envelope ingest endpoint (the same one any
// SDK uses) and proves two things end to end:
//
//  1. Grouping follows the call site (stack frame), not the message text:
//     two different sites logging the identical message land in two
//     distinct groups, while two calls from the same site with different
//     extra attrs (e.g. a different err value) collapse into one.
//  2. A recovered panic's recorded stack — not wherever the log record
//     happens to be built — drives its group's culprit.
func TestJourneySelfReportGroupsByCallSite(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		adm := a.Admin()
		opts := selfreport.Options{Release: "test", ServerName: "kissops.test"}

		// Site A, Site B, then Site A again with a different err attr.
		_, body1 := selfreport.BuildEnvelope(probeSiteA("disk full"), opts, time.Now())
		a.Ingest().Envelope(s.DSNToken, body1).MustStatus(http.StatusAccepted)

		_, body2 := selfreport.BuildEnvelope(probeSiteB(), opts, time.Now())
		a.Ingest().Envelope(s.DSNToken, body2).MustStatus(http.StatusAccepted)

		_, body3 := selfreport.BuildEnvelope(probeSiteA("disk io timeout"), opts, time.Now())
		a.Ingest().Envelope(s.DSNToken, body3).MustStatus(http.StatusAccepted)

		page := adm.Get("/errors").MustOK()
		rows := page.Select("tbody tr")
		if len(rows) != 2 {
			t.Fatalf("/errors after 3 envelopes from 2 call sites: got %d group rows, want 2:\n%v", len(rows), rows)
		}
		for _, row := range rows {
			if !strings.Contains(row, "probe: check failed") {
				t.Errorf("group row %q: title does not contain the logged message", row)
			}
		}

		// A recovered-panic-shaped record: message, "panic" value and a
		// selflog.Stack rooted at probePanicStack. Must open a third group,
		// grouped and labeled by the panicking frame, not by this test's own
		// call site.
		rec := slog.NewRecord(time.Now(), slog.LevelError, "http: handler panicked", 0)
		rec.Add("panic", "boom from probe", "stack", probePanicStack())
		_, body4 := selfreport.BuildEnvelope(rec, opts, time.Now())
		a.Ingest().Envelope(s.DSNToken, body4).MustStatus(http.StatusAccepted)

		page2 := adm.Get("/errors").MustOK()
		rows2 := page2.Select("tbody tr")
		if len(rows2) != 3 {
			t.Fatalf("/errors after the panic-stack envelope: got %d group rows, want 3:\n%v", len(rows2), rows2)
		}
		if !strings.Contains(page2.Body, "probePanicStack") {
			t.Fatalf("/errors: no group's culprit/title names probePanicStack (the panicking function), proving the stack — not the logging site — drove grouping:\n%s", page2.Body)
		}
	})
}
