// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

type captureSink struct {
	mu  sync.Mutex
	got []domain.InstanceEvent
}

func (c *captureSink) Record(e domain.InstanceEvent) {
	c.mu.Lock()
	c.got = append(c.got, e)
	c.mu.Unlock()
}

func withSink(t *testing.T) *captureSink {
	t.Helper()
	resetPreSinkForTest(t)
	c := &captureSink{}
	SetSink(c)
	t.Cleanup(func() { SetSink(nil) })
	return c
}

// resetPreSinkForTest clears the pre-sink buffer and the installed sink, so
// a test exercising the no-sink path never inherits a record (or a sink)
// left over by a previous test in the same run. Both run before and after:
// before, so the test starts from a known-empty state regardless of test
// order; after, so the next test does too.
func resetPreSinkForTest(t *testing.T) {
	t.Helper()
	clear := func() {
		preSink.mu.Lock()
		preSink.s = nil
		preSink.buf = nil
		preSink.mu.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

func TestHandlerSendsWarnAndErrorToSinkNotInfo(t *testing.T) {
	c := withSink(t)
	var out bytes.Buffer
	l := slog.New(NewHandler(&out, false))
	l.Info("routine")
	l.Warn("degraded", "n", 3)
	l.Error("prune failed", "org", "org_a", "err", "boom")

	if len(c.got) != 2 {
		t.Fatalf("sink got %d records, want 2 (warn + error)", len(c.got))
	}
	e := c.got[1]
	if e.Level != "ERROR" || e.Msg != "prune failed" || e.Attrs["org"] != "org_a" || e.Attrs["err"] != "boom" {
		t.Fatalf("error record = %+v", e)
	}
	if !strings.HasPrefix(e.Site, "handler_test.go:") {
		t.Fatalf("site = %q, want this file's name and line", e.Site)
	}
	if !strings.Contains(out.String(), "routine") || !strings.Contains(out.String(), "prune failed") {
		t.Fatalf("stderr text missing lines:\n%s", out.String())
	}
}

// Review focus 3.
func TestHandlerShieldsCredentialsInAttrs(t *testing.T) {
	c := withSink(t)
	slog.New(NewHandler(&bytes.Buffer{}, false)).Error("fetch failed", "url", "https://bob:hunter2@example.com/x?token=abc")
	got := c.got[0].Attrs["url"]
	if strings.Contains(got, "hunter2") || strings.Contains(got, "abc") || !strings.Contains(got, "[Filtered]") {
		t.Fatalf("stored url = %q, want credentials replaced by [Filtered]", got)
	}
}

func TestHandlerJSONIsOneObjectPerLine(t *testing.T) {
	var out bytes.Buffer
	l := slog.New(NewHandler(&out, true))
	l.Info("a", "k", 1)
	l.Error("b")
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want 2:\n%s", len(lines), out.String())
	}
	for _, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("not JSON: %q: %v", ln, err)
		}
		if m["msg"] == nil || m["level"] == nil || m["time"] == nil {
			t.Fatalf("missing msg/level/time: %v", m)
		}
	}
}

// Review focus 1, updated by the cross-task ruling in fix round 1: a record
// logged before any sink is installed is held in the bounded pre-sink
// buffer, not dropped — startup warnings (e.g. "notifiers: ... disabled,
// missing credentials" during app.Build, before StartWorkers calls SetSink)
// must still reach the instance error log once a sink exists, not be lost
// and miscounted as a boot-time drop. This must not be weakened back to
// "no sink always drops": it asserts both that a single early record is
// buffered (Dropped unchanged) AND that it is actually delivered once a
// sink is installed.
func TestHandlerWithoutSinkCountsDrop(t *testing.T) {
	resetPreSinkForTest(t)
	before := Dropped()
	slog.New(NewHandler(&bytes.Buffer{}, false)).Error("early")
	if Dropped() != before {
		t.Fatal("a record within the pre-sink buffer's capacity must not count as dropped")
	}
	c := &captureSink{}
	SetSink(c)
	t.Cleanup(func() { SetSink(nil) })
	if len(c.got) != 1 || c.got[0].Msg != "early" {
		t.Fatalf("installing a sink must deliver the buffered record, got %+v", c.got)
	}
}

// Fix round 1, cross-task ruling: the pre-sink buffer is bounded (100).
// Overflow past that bound is what counts as dropped — not every record
// logged before a sink exists.
func TestHandlerPreSinkBufferOverflowCountsDrop(t *testing.T) {
	resetPreSinkForTest(t)
	before := Dropped()
	l := slog.New(NewHandler(&bytes.Buffer{}, false))
	for i := 0; i < 105; i++ {
		l.Error("early", "i", i)
	}
	if got := Dropped() - before; got != 5 {
		t.Fatalf("dropped = %d, want 5 (105 logged, 100 buffered)", got)
	}
	c := &captureSink{}
	SetSink(c)
	t.Cleanup(func() { SetSink(nil) })
	if len(c.got) != 100 {
		t.Fatalf("sink got %d records, want exactly the 100 that fit in the buffer", len(c.got))
	}
}

func TestHandlerWithAttrsAndGroupReachSink(t *testing.T) {
	c := withSink(t)
	l := slog.New(NewHandler(&bytes.Buffer{}, false)).With("worker", "pruner").WithGroup("db")
	l.Error("query failed", "table", "logs")
	a := c.got[0].Attrs
	if a["worker"] != "pruner" || a["db.table"] != "logs" {
		t.Fatalf("attrs = %v, want worker=pruner and db.table=logs", a)
	}
}

// redactedValue implements slog.LogValuer, the stdlib redaction mechanism: a
// value's real content must never reach anything until LogValue() is called.
type redactedValue struct{}

func (redactedValue) LogValue() slog.Value { return slog.StringValue("REDACTED") }

// Fix-round 1, finding 1: an attr value must be resolved (LogValue() called)
// before it is stringified for the sink, or a LogValuer's real content (what
// it's redacting) leaks into the instance error log as the raw %v of the
// Go value instead of its resolved, safe string.
func TestHandlerResolvesLogValuerBeforeStoring(t *testing.T) {
	c := withSink(t)
	slog.New(NewHandler(&bytes.Buffer{}, false)).Error("fetch failed", "secret", redactedValue{})
	if got := c.got[0].Attrs["secret"]; got != "REDACTED" {
		t.Fatalf("attr = %q, want %q (LogValuer must be resolved before stringifying)", got, "REDACTED")
	}
}

// Fix-round 1, finding 3: ties Handler.Handle to selfstat directly, instead
// of relying on it being an incidental side effect of other tests.
func TestHandlerHandleCountsSiteInSelfstat(t *testing.T) {
	slog.New(NewHandler(&bytes.Buffer{}, false)).Info("something")
	for _, s := range selfstat.Log.Snapshot() {
		if strings.HasPrefix(s.Site, "handler_test.go:") {
			return
		}
	}
	t.Fatal("selfstat.Log.Snapshot() has no site from this file; Handle must count every record's call site")
}
