// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeMonitorLookup struct{ mon *domain.PingMonitor }

func (f *fakeMonitorLookup) LookupPingMonitorByToken(_ context.Context, t string) (*domain.PingMonitor, error) {
	if f.mon != nil && f.mon.Token == t {
		return f.mon, nil
	}
	return nil, domain.ErrNotFound
}

type pingCapture struct{ pinged *domain.PingEvent }

func (p *pingCapture) PublishError(context.Context, *domain.ErrorEvent) error        { return nil }
func (p *pingCapture) PublishLogs(context.Context, []domain.LogEvent) error          { return nil }
func (p *pingCapture) PublishMetrics(context.Context, []domain.SystemMetric) error   { return nil }
func (p *pingCapture) PublishHardware(context.Context, *domain.HardwareCheck) error  { return nil }
func (p *pingCapture) PublishInventory(context.Context, *domain.HostInventory) error { return nil }
func (p *pingCapture) PublishPing(_ context.Context, e *domain.PingEvent) error {
	p.pinged = e
	return nil
}
func (p *pingCapture) PublishTransaction(context.Context, *domain.TransactionEvent) error {
	return nil
}

func TestPingHandlerOK(t *testing.T) {
	mon := &domain.PingMonitor{ID: "mon1", OrgID: "o1", ProjectID: "p1", Token: "tok-abc"}
	cap := &pingCapture{}
	h := NewPingHandler(&fakeMonitorLookup{mon: mon}, cap)
	req := httptest.NewRequest("GET", "/ping/tok-abc", nil)
	req.SetPathValue("token", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || cap.pinged == nil || cap.pinged.Status != "ok" {
		t.Fatalf("status=%d cap=%+v", w.Code, cap.pinged)
	}
}

func TestPingHandlerFail(t *testing.T) {
	mon := &domain.PingMonitor{ID: "mon1", OrgID: "o1", ProjectID: "p1", Token: "tok-abc"}
	cap := &pingCapture{}
	h := NewPingHandler(&fakeMonitorLookup{mon: mon}, cap)
	req := httptest.NewRequest("GET", "/ping/tok-abc?status=fail", nil)
	req.SetPathValue("token", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if cap.pinged == nil || cap.pinged.Status != "fail" {
		t.Fatalf("fail not captured: %+v", cap.pinged)
	}
}

func TestPingHandlerBadToken(t *testing.T) {
	h := NewPingHandler(&fakeMonitorLookup{}, &pingCapture{})
	req := httptest.NewRequest("GET", "/ping/wrong", nil)
	req.SetPathValue("token", "wrong")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404 got %d", w.Code)
	}
}

// fakePingTokens is a narrow fake of TokenLookup for the by-name handler.
type fakePingTokens struct{ tok *domain.IngestToken }

func (f *fakePingTokens) LookupIngestToken(_ context.Context, t string) (*domain.IngestToken, error) {
	if f.tok != nil && f.tok.Token == t {
		return f.tok, nil
	}
	return nil, domain.ErrNotFound
}

// fakeProjectMonitors is a narrow fake of ProjectMonitorLister.
type fakeProjectMonitors struct{ mons []domain.PingMonitor }

func (f *fakeProjectMonitors) ListPingMonitorsForProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.PingMonitor, error) {
	return f.mons, nil
}

func newPingByNameRequest(method, name, token string) *http.Request {
	req := httptest.NewRequest(method, "/v1/ping/"+name, nil)
	req.SetPathValue("name", name)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func TestPingByName_RecordsPing(t *testing.T) {
	tok := &domain.IngestToken{Token: "tok-abc", OrgID: "o1", ProjectID: "p1"}
	mon := domain.PingMonitor{ID: "pm1", OrgID: "o1", ProjectID: "p1", Kind: "cron", Name: "nightly-backup", CreatedAt: time.Now()}
	cap := &pingCapture{}
	h := NewPingByNameHandler(&fakePingTokens{tok: tok}, &fakeProjectMonitors{mons: []domain.PingMonitor{mon}}, cap)
	req := newPingByNameRequest("GET", "nightly-backup", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || cap.pinged == nil || cap.pinged.MonitorID != "pm1" || cap.pinged.OrgID != "o1" {
		t.Fatalf("status=%d cap=%+v", w.Code, cap.pinged)
	}
}

func TestPingByName_UnknownName404(t *testing.T) {
	tok := &domain.IngestToken{Token: "tok-abc", OrgID: "o1", ProjectID: "p1"}
	mon := domain.PingMonitor{ID: "pm1", OrgID: "o1", ProjectID: "p1", Kind: "cron", Name: "other-job", CreatedAt: time.Now()}
	h := NewPingByNameHandler(&fakePingTokens{tok: tok}, &fakeProjectMonitors{mons: []domain.PingMonitor{mon}}, &pingCapture{})
	req := newPingByNameRequest("GET", "nightly-backup", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404 got %d", w.Code)
	}
}

// TestPingByName_UptimeMonitor404 makes sure an uptime monitor sharing the
// same name as the requested cron job does not match — only kind="cron" is
// reachable by name, uptime monitors keep their own probe-driven pings.
func TestPingByName_UptimeMonitor404(t *testing.T) {
	tok := &domain.IngestToken{Token: "tok-abc", OrgID: "o1", ProjectID: "p1"}
	mon := domain.PingMonitor{ID: "pm1", OrgID: "o1", ProjectID: "p1", Kind: "uptime", Name: "nightly-backup", CreatedAt: time.Now()}
	h := NewPingByNameHandler(&fakePingTokens{tok: tok}, &fakeProjectMonitors{mons: []domain.PingMonitor{mon}}, &pingCapture{})
	req := newPingByNameRequest("GET", "nightly-backup", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404 got %d", w.Code)
	}
}

func TestPingByName_MissingToken401(t *testing.T) {
	h := NewPingByNameHandler(&fakePingTokens{}, &fakeProjectMonitors{}, &pingCapture{})
	req := newPingByNameRequest("GET", "nightly-backup", "")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 got %d", w.Code)
	}
}

func TestPingByName_RevokedToken401(t *testing.T) {
	revoked := time.Now()
	tok := &domain.IngestToken{Token: "tok-abc", OrgID: "o1", ProjectID: "p1", RevokedAt: &revoked}
	h := NewPingByNameHandler(&fakePingTokens{tok: tok}, &fakeProjectMonitors{}, &pingCapture{})
	req := newPingByNameRequest("GET", "nightly-backup", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token must 401, got %d", w.Code)
	}
}

// TestPingByName_DuplicateNameUsesOldest: two cron monitors share a name (a
// rename left the old one behind, or a race created two). The oldest wins —
// stable and deterministic regardless of storage return order.
func TestPingByName_DuplicateNameUsesOldest(t *testing.T) {
	tok := &domain.IngestToken{Token: "tok-abc", OrgID: "o1", ProjectID: "p1"}
	newer := time.Now()
	older := newer.Add(-24 * time.Hour)
	mons := []domain.PingMonitor{
		{ID: "pm-newer", OrgID: "o1", ProjectID: "p1", Kind: "cron", Name: "nightly-backup", CreatedAt: newer},
		{ID: "pm-older", OrgID: "o1", ProjectID: "p1", Kind: "cron", Name: "nightly-backup", CreatedAt: older},
	}
	cap := &pingCapture{}
	h := NewPingByNameHandler(&fakePingTokens{tok: tok}, &fakeProjectMonitors{mons: mons}, cap)
	req := newPingByNameRequest("GET", "nightly-backup", "tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || cap.pinged == nil || cap.pinged.MonitorID != "pm-older" {
		t.Fatalf("status=%d cap=%+v, want the older monitor pm-older", w.Code, cap.pinged)
	}
}
