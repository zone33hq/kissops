// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// fakeKind's res is returned by Probe. validateErr, when set, is what
// Validate always returns — for tests of the misconfigured-row skip.
// probeCalls, when set, counts Probe invocations, so a test can prove a
// skipped row was never probed.
type fakeKind struct {
	res         Result
	validateErr error
	probeCalls  *int32
}

func (fakeKind) Name() string  { return "fake" }
func (fakeKind) Label() string { return "Fake" }
func (fakeKind) Fields() []Field {
	return []Field{{Key: "target", Label: "Target", Required: true}}
}
func (f fakeKind) Validate(cfg map[string]string) error {
	if f.validateErr != nil {
		return f.validateErr
	}
	if cfg["target"] == "" {
		return errors.New("target is required")
	}
	return nil
}
func (fakeKind) Target(cfg map[string]string) string { return cfg["target"] }
func (f fakeKind) Probe(context.Context, Env, map[string]string) Result {
	if f.probeCalls != nil {
		atomic.AddInt32(f.probeCalls, 1)
	}
	return f.res
}

// withRegistrySnapshot lets a test call Register against the package-global
// registry without leaking its kind into every other test in the package:
// it snapshots the registry now and restores it when the test ends.
func withRegistrySnapshot(t *testing.T) {
	t.Helper()
	origRegistry := make(map[string]Kind, len(registry))
	for k, v := range registry {
		origRegistry[k] = v
	}
	t.Cleanup(func() { registry = origRegistry })
}

func TestRegistry_LookupAndOrder(t *testing.T) {
	if _, ok := Lookup("uptime"); !ok {
		t.Fatal("http kind must register as uptime")
	}
	if _, ok := Lookup("cron"); ok {
		t.Fatal("cron is passive, never a probe kind")
	}
	var names []string
	for _, k := range Kinds() {
		names = append(names, k.Name())
	}
	if !slices.IsSorted(names) {
		t.Fatalf("Kinds() = %v, want sorted by name — not the registration order Go's per-file init() happens to run in", names)
	}

	withRegistrySnapshot(t)
	defer func() { _ = recover() }()
	Register(fakeKind{})
	Register(fakeKind{}) // duplicate must panic
	t.Fatal("duplicate Register did not panic")
}

func TestRegister_PanicsOnReservedFieldKey(t *testing.T) {
	withRegistrySnapshot(t)
	defer func() {
		if recover() == nil {
			t.Fatal("Register did not panic on a reserved field key")
		}
	}()
	Register(reservedFieldKind{})
}

type reservedFieldKind struct{}

func (reservedFieldKind) Name() string  { return "reserved" }
func (reservedFieldKind) Label() string { return "Reserved" }
func (reservedFieldKind) Fields() []Field {
	return []Field{{Key: "every", Label: "Every", Required: true}}
}
func (reservedFieldKind) Validate(map[string]string) error                     { return nil }
func (reservedFieldKind) Target(map[string]string) string                      { return "" }
func (reservedFieldKind) Probe(context.Context, Env, map[string]string) Result { return Result{} }

// TestRegister_PanicsOnNoRequiredField closes the wire-format trap kissops
// apply relies on: apiclient.MonitorReq.Config is omitempty and the server
// keeps a monitor's existing config when an update omits it, so a kind with
// no required field could have a Config that legitimately encodes as empty,
// and apply could never clear it through a normal update.
func TestRegister_PanicsOnNoRequiredField(t *testing.T) {
	withRegistrySnapshot(t)
	defer func() {
		if recover() == nil {
			t.Fatal("Register did not panic on a kind with no required field")
		}
	}()
	Register(noRequiredFieldKind{})
}

type noRequiredFieldKind struct{}

func (noRequiredFieldKind) Name() string  { return "norequired" }
func (noRequiredFieldKind) Label() string { return "No Required" }
func (noRequiredFieldKind) Fields() []Field {
	return []Field{{Key: "optional", Label: "Optional"}}
}
func (noRequiredFieldKind) Validate(map[string]string) error                     { return nil }
func (noRequiredFieldKind) Target(map[string]string) string                      { return "" }
func (noRequiredFieldKind) Probe(context.Context, Env, map[string]string) Result { return Result{} }

// TestValidateFields_AcceptsUnresolvedVar covers item 3 of the final review:
// `kissops-cli validate` runs a kind's Validate on a config that still carries
// ${NAME} placeholders for variables missing from the shell/`.env` (Load is
// called with allowMissing there). A select, hostport or number check must
// not reject that placeholder as a bad value; a required field holding one
// still counts as present.
func TestValidateFields_AcceptsUnresolvedVar(t *testing.T) {
	fields := []Field{
		{Key: "host", Label: "Host", Type: "hostport", Required: true},
		{Key: "type", Label: "Type", Type: "select", Options: []string{"A", "AAAA"}},
		{Key: "count", Label: "Count", Type: "number"},
	}
	if err := ValidateFields(fields, map[string]string{
		"host": "${DB_HOSTPORT}", "type": "${RECORD_TYPE}", "count": "${N}",
	}); err != nil {
		t.Fatalf("Validate rejected unresolved ${VAR} values: %v", err)
	}
	// A resolved, bad value is still rejected: the var pattern is exact-match
	// only, never a general escape hatch.
	if err := ValidateFields(fields, map[string]string{"host": "no-port", "type": "A"}); err == nil {
		t.Fatal("Validate accepted a malformed hostport that isn't a ${VAR} reference")
	}
	// A required field is still required when the value is neither set nor a
	// var reference.
	if err := ValidateFields(fields, map[string]string{}); err == nil {
		t.Fatal("Validate accepted a missing required field")
	}
	// Not an exact match: a ${VAR} embedded in more text is still checked
	// against the field's own format, same as today.
	if err := ValidateFields(fields, map[string]string{"host": "prefix-${DB_HOSTPORT}"}); err == nil {
		t.Fatal("Validate accepted a value that only partially matches the ${VAR} pattern")
	}
}

func TestRunner_DispatchesByKind(t *testing.T) {
	// monitors fake with one row of kind "fake" and config target=x; the
	// runner must call fakeKind.Probe and record its Result including Detail.
	src := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {{ID: "m1", OrgID: "o1", Kind: "fake", Config: map[string]string{"target": "x"}}},
	}}
	bus := &recordingBus{}
	u := NewUptime(src, bus, time.Minute, 1)
	u.kinds = map[string]Kind{"fake": fakeKind{res: Result{Status: "fail", Detail: "boom", DurationMS: 7}}}
	u.Tick(context.Background())
	ev := bus.lastPing(t)
	if ev.Status != "fail" || ev.Detail != "boom" || ev.DurationMS != 7 {
		t.Fatalf("event = %+v", ev)
	}
}

// TestRunner_SkipsMisconfiguredRowWithoutProbing proves the ruling that a
// misconfigured row must not page: Tick checks the kind's own Validate
// before ever queueing the row, so a row that fails it is never probed and
// nothing lands on the bus for it — unlike an active probe failure, which
// is a page.
func TestRunner_SkipsMisconfiguredRowWithoutProbing(t *testing.T) {
	var calls int32
	src := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {{ID: "m1", OrgID: "o1", Kind: "fake", Config: map[string]string{}}}, // no "target": fails Validate
	}}
	bus := &recordingBus{}
	u := NewUptime(src, bus, time.Minute, 1)
	u.kinds = map[string]Kind{"fake": fakeKind{probeCalls: &calls}}
	u.Tick(context.Background())

	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("Probe was called %d times, want 0 for a misconfigured row", got)
	}
	if len(bus.events) != 0 {
		t.Fatalf("want no bus events for a misconfigured row, got %d: %+v", len(bus.events), bus.events)
	}
}
