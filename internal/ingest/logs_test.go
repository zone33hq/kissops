// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/firehose"
	"github.com/zone33hq/kissops/internal/metrics"
)

type fakeLogsTokenLookup struct{ tok *domain.IngestToken }

func (f *fakeLogsTokenLookup) LookupIngestToken(_ context.Context, t string) (*domain.IngestToken, error) {
	if f.tok != nil && f.tok.Token == t {
		return f.tok, nil
	}
	return nil, domain.ErrNotFound
}

type fakeProjectFlag struct{ drop bool }

func (f *fakeProjectFlag) AccessDropStatic(_ context.Context, _ domain.OrgID, _ domain.ProjectID) (bool, error) {
	return f.drop, nil
}

type captureBus struct {
	mu   sync.Mutex
	logs []domain.LogEvent
}

func (c *captureBus) PublishError(context.Context, *domain.ErrorEvent) error        { return nil }
func (c *captureBus) PublishMetrics(context.Context, []domain.SystemMetric) error   { return nil }
func (c *captureBus) PublishHardware(context.Context, *domain.HardwareCheck) error  { return nil }
func (c *captureBus) PublishInventory(context.Context, *domain.HostInventory) error { return nil }
func (c *captureBus) PublishPing(context.Context, *domain.PingEvent) error          { return nil }
func (c *captureBus) PublishTransaction(context.Context, *domain.TransactionEvent) error {
	return nil
}
func (c *captureBus) PublishLogs(_ context.Context, b []domain.LogEvent) error {
	c.mu.Lock()
	c.logs = append(c.logs, b...)
	c.mu.Unlock()
	return nil
}

func newLogsHandlerFixture(drop bool) (*LogsHandler, *captureBus, *firehose.Buffers, *metrics.Registry) {
	bus := &captureBus{}
	fh := firehose.NewBuffers(50)
	reg := metrics.NewRegistry()
	h := NewLogsHandler(
		&fakeLogsTokenLookup{tok: &domain.IngestToken{Token: "abc", OrgID: "o1", ProjectID: "p1"}},
		&fakeProjectFlag{drop: drop},
		bus, fh, reg,
	)
	return h, bus, fh, reg
}

func TestLogsAppRoute(t *testing.T) {
	h, bus, _, _ := newLogsHandlerFixture(true)
	body := `{"events":[{"ts":"2026-05-13T20:00:00Z","level":"INFO","source":"web-1","raw":"home rendered"}]}`
	req := httptest.NewRequest("POST", "/v1/logs/app", strings.NewReader(body))
	req.SetPathValue("category", "app")
	req.Header.Set("Authorization", "Bearer abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(bus.logs) != 1 || bus.logs[0].Category != "app" {
		t.Fatalf("bus capture: %+v", bus.logs)
	}
}

func TestLogsAccessRouteDropsStaticAsset(t *testing.T) {
	h, bus, fh, _ := newLogsHandlerFixture(true)
	body := `{"events":[
        {"ts":"2026-05-13T20:00:00Z","level":"info","source":"web-1","raw":"GET /static/app.css 200 3ms"},
        {"ts":"2026-05-13T20:00:01Z","level":"info","source":"web-1","raw":"GET /api/users 200 12ms"}
    ]}`
	req := httptest.NewRequest("POST", "/v1/logs/access", strings.NewReader(body))
	req.SetPathValue("category", "access")
	req.Header.Set("Authorization", "Bearer abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d", w.Code)
	}
	if len(bus.logs) != 1 || !strings.Contains(string(bus.logs[0].Raw), "/api/users") {
		t.Fatalf("non-static row should have been kept: %+v", bus.logs)
	}
	evs, _ := fh.Since("p1", time.Unix(0, 0))
	if len(evs) != 2 {
		t.Fatalf("firehose should see both rows (routed + dropped), got %d", len(evs))
	}
	var dropped int
	for _, e := range evs {
		if e.Outcome == "dropped" {
			dropped++
		}
	}
	if dropped != 1 {
		t.Fatalf("expected exactly one dropped event in firehose, got %d", dropped)
	}
}

func TestLogsAccessKeepsStaticWhenFlagOff(t *testing.T) {
	h, bus, _, _ := newLogsHandlerFixture(false)
	body := `{"events":[{"ts":"2026-05-13T20:00:00Z","level":"info","source":"web-1","raw":"GET /static/app.css 200 3ms"}]}`
	req := httptest.NewRequest("POST", "/v1/logs/access", strings.NewReader(body))
	req.SetPathValue("category", "access")
	req.Header.Set("Authorization", "Bearer abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d", w.Code)
	}
	if len(bus.logs) != 1 {
		t.Fatalf("with flag OFF the static row should be kept: %+v", bus.logs)
	}
}

func TestLogsRejectsBadToken(t *testing.T) {
	h, _, _, _ := newLogsHandlerFixture(true)
	req := httptest.NewRequest("POST", "/v1/logs/app", strings.NewReader(`{"events":[]}`))
	req.SetPathValue("category", "app")
	req.Header.Set("Authorization", "Bearer WRONG")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 got %d", w.Code)
	}
}

func TestLogsRejectsUnknownCategory(t *testing.T) {
	h, _, _, _ := newLogsHandlerFixture(true)
	req := httptest.NewRequest("POST", "/v1/logs/bogus", strings.NewReader(`{"events":[]}`))
	req.SetPathValue("category", "bogus")
	req.Header.Set("Authorization", "Bearer abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404 got %d", w.Code)
	}
}
