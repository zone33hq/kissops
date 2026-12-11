// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// countsPerMonitor tallies the ping events the fake bus saw, by monitor.
func countsPerMonitor(bus *fakeBus) map[domain.PingMonitorID]int {
	out := map[domain.PingMonitorID]int{}
	for _, e := range bus.seen() {
		out[e.MonitorID]++
	}
	return out
}

// The runner probes every monitor on every tick and ignores ExpectedEvery, so
// a monitor configured "every 5m" is probed five times too often — and the
// monitors page has been printing "every 5m" the whole time.
//
// With due-time, each monitor is probed on its own interval. This is also what
// makes finer resolution affordable: a monitor that matters can ask for 15s
// without every other monitor paying for it.
func TestTickHonoursPerMonitorInterval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	mon := func(id string, every time.Duration) domain.PingMonitor {
		return domain.PingMonitor{
			ID: domain.PingMonitorID(id), OrgID: "o1", ProjectID: "p1", Kind: "uptime",
			URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET",
			ExpectedEvery: every,
		}
	}
	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": {
		mon("fast", time.Minute),
		mon("slow", 5*time.Minute),
		mon("unset", 0), // no interval configured: falls back to the floor
	}}}
	bus := &fakeBus{}
	u := NewUptime(mons, bus, time.Minute, 2)
	u.httpClient = srv.Client()
	u.env = Env{HTTP: srv.Client(), Timeout: 5 * time.Second}

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	u.now = func() time.Time { return now }

	// Ten minute-ticks.
	for i := 0; i < 10; i++ {
		u.Tick(context.Background())
		now = now.Add(time.Minute)
	}

	got := countsPerMonitor(bus)
	if got["fast"] != 10 {
		t.Errorf("fast (every 1m) probed %d times in 10 ticks, want 10", got["fast"])
	}
	if got["slow"] != 2 {
		t.Errorf("slow (every 5m) probed %d times in 10 ticks, want 2", got["slow"])
	}
	if got["unset"] != 10 {
		t.Errorf("unset interval probed %d times, want 10 (floor is one tick)", got["unset"])
	}
}

// An interval below the floor cannot make the prober run faster than its own
// tick: the floor is the tick period, not a per-monitor promise.
func TestTickFloorsIntervalAtTheTickPeriod(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": {{
		ID: "sub", OrgID: "o1", ProjectID: "p1", Kind: "uptime",
		URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET",
		ExpectedEvery: time.Second,
	}}}}
	bus := &fakeBus{}
	u := NewUptime(mons, bus, time.Minute, 2)
	u.httpClient = srv.Client()
	u.env = Env{HTTP: srv.Client(), Timeout: 5 * time.Second}

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	u.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		u.Tick(context.Background())
		now = now.Add(time.Minute)
	}
	if n := countsPerMonitor(bus)["sub"]; n != 3 {
		t.Errorf("sub-tick interval probed %d times in 3 ticks, want 3", n)
	}
}

// A restart loses the in-memory schedule, so everything is due at once. That is
// the same burst the runner produces on every tick today, and it is why the
// schedule needs no column: a monitor probed once too often after a deploy is
// not a problem worth a migration.
func TestNewRunnerProbesEverythingOnTheFirstTick(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": {{
		ID: "hourly", OrgID: "o1", ProjectID: "p1", Kind: "uptime",
		URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET",
		ExpectedEvery: time.Hour,
	}}}}
	bus := &fakeBus{}
	u := NewUptime(mons, bus, time.Minute, 2)
	u.httpClient = srv.Client()
	u.env = Env{HTTP: srv.Client(), Timeout: 5 * time.Second}
	u.Tick(context.Background())

	if n := countsPerMonitor(bus)["hourly"]; n != 1 {
		t.Errorf("first tick probed an hourly monitor %d times, want 1", n)
	}
}

// A project snoozed for a deploy still gets probed — the warroom and the pager
// need the truth — but those samples are marked so the availability figure
// ignores them. The flag is set when the probe runs, so a snooze declared
// afterwards can never excuse a failure retroactively.
func TestProbesDuringASnoozedDeployAreMarkedExcluded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	mons := &fakeMonitors{
		mons: map[domain.OrgID][]domain.PingMonitor{"o1": {
			{ID: "deploying", OrgID: "o1", ProjectID: "p_deploy", Kind: "uptime",
				URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET"},
			{ID: "normal", OrgID: "o1", ProjectID: "p_normal", Kind: "uptime",
				URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET"},
		}},
		snoozed: map[domain.ProjectID]time.Time{"p_deploy": now.Add(5 * time.Minute)},
	}
	bus := &fakeBus{}
	u := NewUptime(mons, bus, time.Minute, 2)
	u.httpClient = srv.Client()
	u.env = Env{HTTP: srv.Client(), Timeout: 5 * time.Second}
	u.now = func() time.Time { return now }
	u.Tick(context.Background())

	byMonitor := map[domain.PingMonitorID]*domain.PingEvent{}
	for _, e := range bus.seen() {
		byMonitor[e.MonitorID] = e
	}
	if len(byMonitor) != 2 {
		t.Fatalf("got %d monitors probed, want 2 — a snooze must not stop probing", len(byMonitor))
	}
	if !byMonitor["deploying"].Excluded {
		t.Error("probe of a snoozed project: Excluded = false, want true")
	}
	if byMonitor["deploying"].Status != "ok" {
		t.Errorf("snoozed project's status = %q, want the true result (ok)", byMonitor["deploying"].Status)
	}
	if byMonitor["normal"].Excluded {
		t.Error("probe of an un-snoozed project: Excluded = true, want false")
	}

	// Snooze expired: samples count again, with no action from anyone.
	now = now.Add(10 * time.Minute)
	bus.reset()
	u.Tick(context.Background())
	for _, e := range bus.seen() {
		if e.Excluded {
			t.Errorf("monitor %s still excluded after the snooze expired", e.MonitorID)
		}
	}
}

// Ticks are never exactly one period apart: tickAt is read after a database
// query, so it carries that query's wait for the connection, and the wait
// differs from one tick to the next. Measured on the SQLite test instance
// (2026-10-07): a tick a few milliseconds "early" against the previous one
// found its every-1m monitors not yet due and skipped them, so they ran every
// two minutes most of the time and showed as late. A due time within half a
// tick counts as due.
func TestTickToleratesJitterAroundTheDueTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	mons := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": {
		{ID: "fast", OrgID: "o1", ProjectID: "p1", Kind: "uptime",
			URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET",
			ExpectedEvery: time.Minute},
		{ID: "slow", OrgID: "o1", ProjectID: "p1", Kind: "uptime",
			URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET",
			ExpectedEvery: 5 * time.Minute},
	}}}
	bus := &fakeBus{}
	u := NewUptime(mons, bus, time.Minute, 2)
	u.httpClient = srv.Client()
	u.env = Env{HTTP: srv.Client(), Timeout: 5 * time.Second}

	// Ten ticks one minute apart, each read 0-4ms late, alternating.
	start := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	var now time.Time
	u.now = func() time.Time { return now }
	for i := 0; i < 10; i++ {
		now = start.Add(time.Duration(i)*time.Minute + time.Duration((i%2)*4)*time.Millisecond)
		u.Tick(context.Background())
	}

	got := countsPerMonitor(bus)
	if got["fast"] != 10 {
		t.Errorf("every-1m monitor probed %d times in 10 jittered ticks, want 10", got["fast"])
	}
	if got["slow"] != 2 {
		t.Errorf("every-5m monitor probed %d times in 10 jittered ticks, want 2 (tolerance must not make it run early)", got["slow"])
	}
}
