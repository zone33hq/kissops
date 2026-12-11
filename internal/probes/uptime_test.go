// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
)

// fakeBus collects published pings. The worker pool calls PublishPing from
// several goroutines at once, so the slice needs a lock: a test that probes
// more than one monitor per tick races without it (the race detector found
// exactly that).
type fakeBus struct {
	mu     sync.Mutex
	events []*domain.PingEvent
}

func (f *fakeBus) PublishError(context.Context, *domain.ErrorEvent) error        { return nil }
func (f *fakeBus) PublishLogs(context.Context, []domain.LogEvent) error          { return nil }
func (f *fakeBus) PublishMetrics(context.Context, []domain.SystemMetric) error   { return nil }
func (f *fakeBus) PublishHardware(context.Context, *domain.HardwareCheck) error  { return nil }
func (f *fakeBus) PublishInventory(context.Context, *domain.HostInventory) error { return nil }
func (f *fakeBus) PublishPing(_ context.Context, e *domain.PingEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
	return nil
}

// seen returns a copy of the published events, safe to read after a Tick.
func (f *fakeBus) seen() []*domain.PingEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*domain.PingEvent(nil), f.events...)
}

// reset drops what has been collected so far.
func (f *fakeBus) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = nil
}
func (f *fakeBus) PublishTransaction(context.Context, *domain.TransactionEvent) error {
	return nil
}

type fakeMonitors struct {
	mons      map[domain.OrgID][]domain.PingMonitor
	tlsExpiry map[domain.PingMonitorID]time.Time
	snoozed   map[domain.ProjectID]time.Time
}

func (f *fakeMonitors) ListSnoozedProjects(_ context.Context, orgID domain.OrgID, now time.Time) ([]domain.ProjectID, error) {
	var out []domain.ProjectID
	for id, until := range f.snoozed {
		if until.After(now) {
			out = append(out, id)
		}
	}
	return out, nil
}

func (f *fakeMonitors) ListPingMonitors(_ context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error) {
	return f.mons[orgID], nil
}
func (f *fakeMonitors) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	ids := make([]domain.OrgID, 0, len(f.mons))
	for k := range f.mons {
		ids = append(ids, k)
	}
	return ids, nil
}
func (f *fakeMonitors) UpdateMonitorTLSExpiry(_ context.Context, _ domain.OrgID, id domain.PingMonitorID, expiry *time.Time) error {
	if f.tlsExpiry == nil {
		f.tlsExpiry = map[domain.PingMonitorID]time.Time{}
	}
	if expiry == nil {
		delete(f.tlsExpiry, id)
		return nil
	}
	f.tlsExpiry[id] = *expiry
	return nil
}

func TestUptimeProbe_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	bus := &fakeBus{}
	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {{ID: "m1", OrgID: "o1", Kind: "uptime", URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5}},
	}}
	u := NewUptime(mons, bus, time.Minute, 2).WithPolicy(loopbackPolicy)
	u.Tick(context.Background())

	if len(bus.events) != 1 {
		t.Fatalf("want 1 event got %d", len(bus.events))
	}
	if bus.events[0].Status != "ok" {
		t.Fatalf("want status=ok got %s", bus.events[0].Status)
	}
}

func TestUptimeProbe_WrongStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()

	bus := &fakeBus{}
	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {{ID: "m1", OrgID: "o1", Kind: "uptime", URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5}},
	}}
	u := NewUptime(mons, bus, time.Minute, 2).WithPolicy(loopbackPolicy)
	u.Tick(context.Background())

	if len(bus.events) != 1 || bus.events[0].Status != "fail" {
		t.Fatalf("want fail, got %+v", bus.events)
	}
}

func TestUptimeProbe_CustomExpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	}))
	defer srv.Close()

	bus := &fakeBus{}
	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {{ID: "m1", OrgID: "o1", Kind: "uptime", URL: srv.URL, ExpectedStatus: 204, TimeoutSeconds: 5}},
	}}
	u := NewUptime(mons, bus, time.Minute, 2).WithPolicy(loopbackPolicy)
	u.Tick(context.Background())

	if len(bus.events) != 1 || bus.events[0].Status != "ok" {
		t.Fatalf("want ok for 204 with ExpectedStatus=204, got %+v", bus.events)
	}
}

func TestUptimeProbe_NetworkFailure(t *testing.T) {
	bus := &fakeBus{}
	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {{ID: "m1", OrgID: "o1", Kind: "uptime",
			URL: "http://127.0.0.1:1", ExpectedStatus: 200, TimeoutSeconds: 2}},
	}}
	u := NewUptime(mons, bus, time.Minute, 2).WithPolicy(loopbackPolicy)
	u.Tick(context.Background())

	if len(bus.events) != 1 || bus.events[0].Status != "fail" {
		t.Fatalf("want fail on connection refused, got %+v", bus.events)
	}
}

func TestUptimeTick_SkipsCronAndMisconfiguredUptime(t *testing.T) {
	bus := &fakeBus{}
	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{
		"o1": {
			{ID: "cron1", OrgID: "o1", Kind: "cron", URL: "http://example.com"},
			{ID: "up_no_url", OrgID: "o1", Kind: "uptime", URL: ""},
		},
	}}
	u := NewUptime(mons, bus, time.Minute, 2)
	u.Tick(context.Background())

	// Cron is the one passive kind (domain.IsActiveMonitorKind) — pinged in
	// from outside, never queued here. The uptime monitor without a URL
	// fails httpKind's Validate ("URL is required") and is skipped before
	// ever reaching Probe: a misconfigured row must not page, so nothing
	// reaches the bus for it either.
	if len(bus.events) != 0 {
		t.Fatalf("want no events for cron + misconfigured uptime, got %d: %+v", len(bus.events), bus.events)
	}
}

func TestProbeRefusesBlockedDestination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	u := NewUptime(nil, nil, 60*time.Second, 1).
		WithTransport(netguard.Policy{AllowPrivate: false}.Transport())
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	_, err := u.httpClient.Do(req)
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked (loopback under saas policy)", err)
	}
}

// loopbackPolicy opts a test out of NewUptime's strict default so it can
// probe an httptest server on 127.0.0.1; link-local stays refused.
var loopbackPolicy = netguard.Policy{AllowPrivate: true}

// A prober nobody wired with a policy must fail closed: every kind dials
// through the strict default, so loopback is refused for HTTP and TCP alike.
func TestNewUptime_DefaultPolicyRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	u := NewUptime(nil, nil, 60*time.Second, 1)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := u.httpClient.Do(req); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("HTTP: err = %v, want ErrBlocked", err)
	}
	if _, err := u.env.Dial(context.Background(), "tcp", srv.Listener.Addr().String()); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("dial: err = %v, want ErrBlocked", err)
	}
	if _, err := u.env.LookupHost(context.Background(), "127.0.0.1"); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("lookup: err = %v, want ErrBlocked", err)
	}
}
