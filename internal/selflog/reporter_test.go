// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"bytes"
	"log/slog"
	"sync"
	"testing"
)

type captureReporter struct {
	mu  sync.Mutex
	got []slog.Record
}

func (c *captureReporter) Report(r slog.Record) {
	c.mu.Lock()
	c.got = append(c.got, r)
	c.mu.Unlock()
}

func TestReporterGetsErrorsOnlyWithPC(t *testing.T) {
	rep := &captureReporter{}
	SetReporter(rep)
	t.Cleanup(func() { SetReporter(nil) })

	l := slog.New(NewHandler(&bytes.Buffer{}, false))
	l.Warn("not forwarded")
	l.Error("forwarded", "k", "v")

	if len(rep.got) != 1 || rep.got[0].Message != "forwarded" {
		t.Fatalf("reporter got %d records, want only the error", len(rep.got))
	}
	if rep.got[0].PC == 0 {
		t.Fatal("record reached the reporter without its PC")
	}
}

func TestNoReporterIsFine(t *testing.T) {
	SetReporter(nil)
	slog.New(NewHandler(&bytes.Buffer{}, false)).Error("nobody listening")
}

func TestReporterRecordIsGroupQualified(t *testing.T) {
	rep := &captureReporter{}
	SetReporter(rep)
	t.Cleanup(func() { SetReporter(nil) })

	l := slog.New(NewHandler(&bytes.Buffer{}, false)).With("worker", "pruner").WithGroup("db")
	l.Error("query failed", "table", "logs")

	if len(rep.got) != 1 {
		t.Fatalf("reporter got %d records, want 1", len(rep.got))
	}
	got := map[string]string{}
	rep.got[0].Attrs(func(a slog.Attr) bool {
		got[a.Key] = a.Value.String()
		return true
	})
	if got["worker"] != "pruner" {
		t.Fatalf("attrs = %v, want worker=pruner (from WithAttrs, unprefixed: added before WithGroup)", got)
	}
	if got["db.table"] != "logs" {
		t.Fatalf("attrs = %v, want db.table=logs (inline attr qualified by the active group)", got)
	}
}
