// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfreport

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/selflog"
)

func record(t *testing.T, level slog.Level, msg string, attrs ...any) slog.Record {
	t.Helper()
	var pcs [1]uintptr
	runtime.Callers(2, pcs[:])
	r := slog.NewRecord(time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC), level, msg, pcs[0])
	r.Add(attrs...)
	return r
}

func payload(t *testing.T, body []byte) map[string]any {
	t.Helper()
	lines := bytes.Split(bytes.TrimSpace(body), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("envelope has %d lines, want 3 (header, item header, event):\n%s", len(lines), body)
	}
	var item map[string]any
	if err := json.Unmarshal(lines[1], &item); err != nil || item["type"] != "event" {
		t.Fatalf("item header = %s (%v)", lines[1], err)
	}
	var ev map[string]any
	if err := json.Unmarshal(lines[2], &ev); err != nil {
		t.Fatalf("event not JSON: %v", err)
	}
	return ev
}

func TestBuildEnvelopeFromLoggedError(t *testing.T) {
	r := record(t, slog.LevelError, "retention: prune failed", "org", "org_a", "err", "database is locked")
	site, body := BuildEnvelope(r, Options{Release: "1.2.3", ServerName: "kissops.example"}, r.Time)
	if !strings.HasPrefix(site, "event_test.go:") {
		t.Fatalf("site = %q", site)
	}
	ev := payload(t, body)
	exc := ev["exception"].([]any)[0].(map[string]any)
	if exc["type"] != "kissops.Error" || exc["value"] != "retention: prune failed" {
		t.Fatalf("exception = %v", exc)
	}
	frames := exc["stacktrace"].(map[string]any)["frames"].([]any)
	last := frames[len(frames)-1].(map[string]any)
	if !strings.HasSuffix(last["function"].(string), "TestBuildEnvelopeFromLoggedError") || last["in_app"] != true {
		t.Fatalf("crash frame = %v, want this test function, in_app", last)
	}
	extra := ev["extra"].(map[string]any)
	if extra["org"] != "org_a" || extra["err"] != "database is locked" {
		t.Fatalf("extra = %v", extra)
	}
	if ev["level"] != "error" || ev["platform"] != "go" || ev["release"] != "1.2.3" || ev["server_name"] != "kissops.example" || ev["logger"] != "kissops" {
		t.Fatalf("envelope fields = %v", ev)
	}
	if id, _ := ev["event_id"].(string); len(id) != 32 {
		t.Fatalf("event_id = %q, want 32 hex chars", id)
	}
}

// Review focus 3.
func TestPanicStackAndShielding(t *testing.T) {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(1, pcs)
	r := record(t, slog.LevelError, "http: handler panicked",
		"panic", "dial https://bob:hunter2@db.internal/x failed",
		"stack", selflog.Stack(pcs[:n]))
	site, body := BuildEnvelope(r, Options{}, r.Time)
	ev := payload(t, body)
	exc := ev["exception"].([]any)[0].(map[string]any)
	if exc["type"] != "panic" {
		t.Fatalf("type = %v, want panic", exc["type"])
	}
	if v := exc["value"].(string); strings.Contains(v, "hunter2") || !strings.Contains(v, "[Filtered]") {
		t.Fatalf("panic value not shielded: %q", v)
	}
	if ev["level"] != "fatal" {
		t.Fatalf("level = %v, want fatal for a panic", ev["level"])
	}
	frames := exc["stacktrace"].(map[string]any)["frames"].([]any)
	last := frames[len(frames)-1].(map[string]any)
	if !strings.HasSuffix(last["function"].(string), "TestPanicStackAndShielding") {
		t.Fatalf("crash frame = %v, want the panicking function (from the Stack attr), not the logging site", last)
	}
	if !strings.HasPrefix(site, "event_test.go:") {
		t.Fatalf("site = %q, want the panic location", site)
	}
	if _, ok := ev["extra"].(map[string]any)["stack"]; ok {
		t.Fatal("the stack attr should become frames, not an extra field")
	}
}

// Fix round 1, finding 1: Filename is derived from the frame's Function (its
// fully-qualified package import path, which is always complete regardless
// of -trimpath or where the module happens to be checked out on disk), not
// from File — which, outside a -trimpath build, is just the real absolute
// path on whatever machine compiled it. This test runs as a plain local
// `go test` (no -trimpath), so it only passes if the Function-based rule is
// used: the file-path-substring rule it replaces finds nothing to strip
// here, because this checkout's directory isn't named "kissops".
func TestFrameFilenameIsModuleRelative(t *testing.T) {
	r := record(t, slog.LevelError, "boom")
	_, body := BuildEnvelope(r, Options{}, r.Time)
	ev := payload(t, body)
	frames := ev["exception"].([]any)[0].(map[string]any)["stacktrace"].(map[string]any)["frames"].([]any)
	last := frames[len(frames)-1].(map[string]any)
	if got := last["filename"]; got != "internal/selfreport/event_test.go" {
		t.Fatalf("filename = %v, want internal/selfreport/event_test.go (module-relative, derived from Function)", got)
	}
}

func TestModuleRelativeFilenameFallsBackOutsideModule(t *testing.T) {
	for _, tc := range []struct{ function, file, want string }{
		{"strings.TrimPrefix", "/usr/local/go/src/strings/strings.go", "strings.go"},
		{"main.main", "/build/wherever/cmd/kissops/main.go", "main.go"},
	} {
		if got := moduleRelativeFilename(tc.function, tc.file); got != tc.want {
			t.Errorf("moduleRelativeFilename(%q, %q) = %q, want %q", tc.function, tc.file, got, tc.want)
		}
	}
}

// Fix round 1, finding 2: a logged (non-panic) exception's value is the
// record's Message, shielded exactly like every other value sent.
func TestBuildEnvelopeShieldsLoggedMessage(t *testing.T) {
	r := record(t, slog.LevelError, "fetch failed: https://u:p@h/x")
	_, body := BuildEnvelope(r, Options{}, r.Time)
	ev := payload(t, body)
	v := ev["exception"].([]any)[0].(map[string]any)["value"].(string)
	if strings.Contains(v, "u:p@h") || !strings.Contains(v, "[Filtered]") {
		t.Fatalf("logged message not shielded: %q", v)
	}
}

// Finding 2(b) (defence in depth): the forwarder crosses an instance
// boundary (KISSOPS_SELF_DSN may point at another org's project entirely),
// so it must never forward a person-like attr regardless of what a call
// site chose to log locally (I9 keeps the local log raw). Group-qualified
// keys (e.g. "user.email") are caught by matching on the last dot-segment.
func TestBuildEnvelopeDropsPersonAttrs(t *testing.T) {
	r := record(t, slog.LevelError, "invite: CreateUser failed",
		"email", "a@b.c", "user.email", "x@y.z", "org", "org_a")
	_, body := BuildEnvelope(r, Options{}, r.Time)
	ev := payload(t, body)
	extra := ev["extra"].(map[string]any)
	if len(extra) != 1 || extra["org"] != "org_a" {
		t.Fatalf("extra = %v, want only org (email and user.email must be dropped)", extra)
	}
}

// Broader coverage for the same rule: every listed suffix, bare and
// group-qualified, is dropped; everything else (including a key that merely
// contains one of the words without ending in it) still forwards.
func TestBuildEnvelopeDropsEveryPersonAttrSuffix(t *testing.T) {
	for _, key := range []string{
		"email", "e-mail", "mail", "phone", "username", "user_name",
		"name", "first_name", "last_name", "address", "ip",
		"db.email", "contact.phone", "Account.Name", "caller.IP",
	} {
		r := record(t, slog.LevelError, "boom", key, "sensitive-value", "org", "org_a")
		_, body := BuildEnvelope(r, Options{}, r.Time)
		ev := payload(t, body)
		extra := ev["extra"].(map[string]any)
		if len(extra) != 1 || extra["org"] != "org_a" {
			t.Errorf("key %q: extra = %v, want only org", key, extra)
		}
	}

	// Sanity: an unrelated attr key is still forwarded.
	r := record(t, slog.LevelError, "boom", "err", "database is locked", "org", "org_a")
	_, body := BuildEnvelope(r, Options{}, r.Time)
	ev := payload(t, body)
	extra := ev["extra"].(map[string]any)
	if extra["err"] != "database is locked" || extra["org"] != "org_a" {
		t.Fatalf("extra = %v, want err and org both forwarded", extra)
	}
}
