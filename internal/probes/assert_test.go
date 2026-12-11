// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type recordingBus struct {
	mu     sync.Mutex
	events []*domain.PingEvent
}

func (b *recordingBus) PublishPing(_ context.Context, e *domain.PingEvent) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, e)
	return nil
}

func (b *recordingBus) last() *domain.PingEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) == 0 {
		return nil
	}
	return b.events[len(b.events)-1]
}

// lastPing is last(), failing the test instead of returning nil — for tests
// that always expect an event and would rather see "no ping event recorded"
// than a nil-pointer panic on the line after.
func (b *recordingBus) lastPing(t *testing.T) *domain.PingEvent {
	t.Helper()
	ev := b.last()
	if ev == nil {
		t.Fatal("no ping event recorded")
	}
	return ev
}

// The probe only ever calls PublishPing; the rest of EventBus is here to
// satisfy the interface.
func (b *recordingBus) PublishError(context.Context, *domain.ErrorEvent) error       { return nil }
func (b *recordingBus) PublishLogs(context.Context, []domain.LogEvent) error         { return nil }
func (b *recordingBus) PublishMetrics(context.Context, []domain.SystemMetric) error  { return nil }
func (b *recordingBus) PublishHardware(context.Context, *domain.HardwareCheck) error { return nil }
func (b *recordingBus) PublishInventory(context.Context, *domain.HostInventory) error {
	return nil
}
func (b *recordingBus) PublishTransaction(context.Context, *domain.TransactionEvent) error {
	return nil
}

type noopMonitors struct{}

func (noopMonitors) ListPingMonitors(context.Context, domain.OrgID) ([]domain.PingMonitor, error) {
	return nil, nil
}
func (noopMonitors) ListOrgIDs(context.Context) ([]domain.OrgID, error) { return nil, nil }
func (noopMonitors) UpdateMonitorTLSExpiry(context.Context, domain.OrgID, domain.PingMonitorID, *time.Time) error {
	return nil
}

func probeOnce(t *testing.T, body string, status int, assertion string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	bus := &recordingBus{}
	u := &Uptime{
		bus:        bus,
		monitors:   noopMonitors{},
		httpClient: srv.Client(),
	}
	u.probe(context.Background(), domain.PingMonitor{
		ID: "m1", OrgID: "o1", ProjectID: "p1", Kind: "uptime",
		URL: srv.URL, ExpectedStatus: 200, TimeoutSeconds: 5, Method: "GET",
		BodyContains: assertion,
	}, nil)
	ev := bus.last()
	if ev == nil {
		t.Fatal("probe recorded nothing")
	}
	return ev.Status
}

// The failure a status code cannot see: "un WordPress cassé renvoie souvent
// 200". A broken theme, a failed deploy and a database error page all answer
// 200 while the site is unusable.
func TestProbe_ContentAssertion(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		status    int
		assertion string
		want      string
	}{
		{"no assertion, 200 is up", "anything at all", 200, "", "ok"},
		{"assertion present", "<h1>Add to cart</h1>", 200, "Add to cart", "ok"},
		{
			name: "200 but the assertion is gone — the case this exists for",
			body: "<h1>Error establishing a database connection</h1>", status: 200,
			assertion: "Add to cart", want: "fail",
		},
		{"assertion cannot rescue a bad status", "Add to cart", 500, "Add to cart", "fail"},
		{"no assertion, bad status still fails", "whatever", 500, "", "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := probeOnce(t, tc.body, tc.status, tc.assertion); got != tc.want {
				t.Errorf("status = %q, want %q", got, tc.want)
			}
		})
	}
}

// The body read is bounded so a probe cannot pull a large page into memory
// every minute. An assertion beyond the cap is treated as absent rather than
// silently making the read unbounded.
func TestProbe_AssertionReadIsBounded(t *testing.T) {
	body := strings.Repeat("x", maxAssertBytes+4096) + "NEEDLE"
	if got := probeOnce(t, body, 200, "NEEDLE"); got != "fail" {
		t.Fatalf("status = %q; a needle past the %d-byte cap must not be found, "+
			"or the cap is not being applied", got, maxAssertBytes)
	}
	// And the same needle inside the cap is found.
	if got := probeOnce(t, "NEEDLE"+strings.Repeat("x", 100), 200, "NEEDLE"); got != "ok" {
		t.Fatalf("status = %q, want ok", got)
	}
}

func (noopMonitors) ListSnoozedProjects(context.Context, domain.OrgID, time.Time) ([]domain.ProjectID, error) {
	return nil, nil
}
