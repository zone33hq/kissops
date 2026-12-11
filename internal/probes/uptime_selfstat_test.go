// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// findUptimeBeat returns the latest "uptime" record from selfstat.Beats(),
// failing the test if Tick never beat.
func findUptimeBeat(t *testing.T) selfstat.BeatRecord {
	t.Helper()
	for _, b := range selfstat.Beats() {
		if b.Name == "uptime" {
			return b
		}
	}
	t.Fatal(`no "uptime" beat recorded`)
	return selfstat.BeatRecord{}
}

// erroringOrgSource fails ListOrgIDs unconditionally. Tick's first exit path
// returns before touching any org, so the other two methods are never
// called on this path.
type erroringOrgSource struct{ err error }

func (e erroringOrgSource) ListPingMonitors(context.Context, domain.OrgID) ([]domain.PingMonitor, error) {
	return nil, nil
}
func (e erroringOrgSource) ListOrgIDs(context.Context) ([]domain.OrgID, error) {
	return nil, e.err
}
func (e erroringOrgSource) UpdateMonitorTLSExpiry(context.Context, domain.OrgID, domain.PingMonitorID, *time.Time) error {
	return nil
}

// TestUptimeTickBeatsOnListOrgIDsFailure proves the beat fires on Tick's
// first exit path: ListOrgIDs failing before any org is touched. A beat
// written only at the bottom of Tick would never run here, and a worker
// that looks dead every time org lookup fails is exactly the false
// worker_silent alarm the beat exists to prevent.
func TestUptimeTickBeatsOnListOrgIDsFailure(t *testing.T) {
	boom := errors.New("boom")
	u := NewUptime(erroringOrgSource{err: boom}, &fakeBus{}, time.Minute, 2)
	u.Tick(context.Background())

	rec := findUptimeBeat(t)
	if rec.ErrType == "" {
		t.Fatal("beat on ListOrgIDs failure must record an error type")
	}
	if rec.Fields["orgs"] != 0 {
		t.Fatalf("orgs = %d, want 0 (ListOrgIDs failed before any org was seen)", rec.Fields["orgs"])
	}
	if rec.Fields["probed"] != 0 {
		t.Fatalf("probed = %d, want 0", rec.Fields["probed"])
	}
	if _, ok := rec.Fields["duration_ms"]; !ok {
		t.Fatal("beat missing duration_ms")
	}
}

// TestUptimeTickBeatsOnCtxCancelledMidQueue proves the beat fires on Tick's
// second exit path: the context is cancelled while jobs are still being
// queued (around uptime.go's "case <-ctx.Done(): close(jobs); return").
//
// This is made deterministic, not a timing race: the jobs channel has a
// 64-slot buffer, the Uptime here is built with zero workers so nothing
// ever drains it, and more than 64 monitors are offered. The first 64
// sends succeed without blocking; the 65th cannot proceed because the
// buffer is full, so the select's *only* ready case is the already-closed
// ctx.Done() — the early return is forced by the 65th monitor at the very
// latest, regardless of how the runtime schedules anything.
func TestUptimeTickBeatsOnCtxCancelledMidQueue(t *testing.T) {
	mons := make([]domain.PingMonitor, 100)
	for i := range mons {
		mons[i] = domain.PingMonitor{
			ID:    domain.PingMonitorID(fmt.Sprintf("m%d", i)),
			OrgID: "o1",
			Kind:  "uptime",
			URL:   "http://example.invalid",
		}
	}
	src := &fakeMonitors{mons: map[domain.OrgID][]domain.PingMonitor{"o1": mons}}

	// concurrency: 0 — bypass NewUptime's floor by constructing directly so
	// no worker ever drains `jobs`, guaranteeing the buffer fills.
	u := &Uptime{monitors: src, bus: &fakeBus{}, interval: time.Minute, concurrency: 0, httpClient: &http.Client{}}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u.Tick(ctx)

	rec := findUptimeBeat(t)
	// A ctx-cancelled-mid-queue pass (a routine `make ship` restart, say)
	// must not read as a fault: ErrType stays empty, and the truncation is
	// visible only as the "cancelled" count.
	if rec.ErrType != "" {
		t.Fatalf("ErrType = %q, want empty — a graceful shutdown is not a fault", rec.ErrType)
	}
	if rec.Fields["cancelled"] != 1 {
		t.Fatalf("cancelled = %d, want 1", rec.Fields["cancelled"])
	}
	if rec.Fields["orgs"] != 1 {
		t.Fatalf("orgs = %d, want 1", rec.Fields["orgs"])
	}
	if rec.Fields["probed"] > 64 {
		t.Fatalf("probed = %d, want <= 64 (jobs channel capacity, since nothing drains it)", rec.Fields["probed"])
	}
	if _, ok := rec.Fields["duration_ms"]; !ok {
		t.Fatal("beat missing duration_ms")
	}
}

func (erroringOrgSource) ListSnoozedProjects(context.Context, domain.OrgID, time.Time) ([]domain.ProjectID, error) {
	return nil, nil
}
