// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestSentryHandler_ParsesRequestUserBreadcrumbs(t *testing.T) {
	bus := &fakeBus{}
	tok := &domain.IngestToken{Token: "k", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

	body := map[string]any{
		"event_id":  "evt_1",
		"timestamp": "2026-05-13T12:00:00Z",
		"level":     "error",
		"platform":  "python",
		"exception": map[string]any{
			"values": []any{map[string]any{"type": "KeyError", "value": "boom"}},
		},
		"request": map[string]any{
			"url":          "https://example.com/checkout",
			"method":       "POST",
			"query_string": "a=1&b=2",
			"headers":      map[string]string{"User-Agent": "test/1"},
			"data":         map[string]any{"item": "abc"},
		},
		"user": map[string]any{
			"id":         "u_42",
			"email":      "alice@example.com",
			"username":   "alice",
			"ip_address": "1.2.3.4",
		},
		"breadcrumbs": map[string]any{
			"values": []any{
				map[string]any{"timestamp": 1747137000.0, "type": "http", "category": "request", "level": "info", "message": "GET /api/orders"},
				map[string]any{"timestamp": 1747137001.5, "category": "log", "level": "warning", "message": "cache miss"},
			},
		},
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/1/store/", bytes.NewReader(raw))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=k")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status: want 202, got %d body=%s", rec.Code, rec.Body.String())
	}
	if len(bus.events) != 1 {
		t.Fatalf("want 1 event, got %d", len(bus.events))
	}
	e := bus.events[0]
	if e.Request == nil || e.Request.URL != "https://example.com/checkout" || e.Request.Method != "POST" {
		t.Fatalf("Request: %+v", e.Request)
	}
	if e.Request.Headers["User-Agent"] != "test/1" {
		t.Fatalf("Request headers: %+v", e.Request.Headers)
	}
	if e.User == nil || e.User.Email != "alice@example.com" || e.User.IPAddress != "1.2.3.4" {
		t.Fatalf("User: %+v", e.User)
	}
	if len(e.Breadcrumbs) != 2 {
		t.Fatalf("Breadcrumbs len: %d", len(e.Breadcrumbs))
	}
	if e.Breadcrumbs[0].Message != "GET /api/orders" || e.Breadcrumbs[1].Level != "warning" {
		t.Fatalf("Breadcrumbs content: %+v", e.Breadcrumbs)
	}
	if e.Breadcrumbs[0].Timestamp.IsZero() {
		t.Fatalf("Breadcrumb timestamp not parsed: %+v", e.Breadcrumbs[0])
	}
}

func TestToErrorEvent_BrowserAndOSContextsBecomeTags(t *testing.T) {
	raw := []byte(`{"event_id":"c0ffee00c0ffee00c0ffee00c0ffee00","platform":"javascript","contexts":{"browser":{"name":"Chrome","version":"128.0.0"},"os":{"name":"macOS","version":"14.6"},"device":{"family":"Mac"}},"tags":{"page":"checkout"}}`)
	var p sentryStorePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	e := p.toErrorEvent("o", "p")
	if e.Tags["browser"] != "Chrome 128.0.0" || e.Tags["os"] != "macOS 14.6" || e.Tags["page"] != "checkout" {
		t.Fatalf("tags = %v", e.Tags)
	}
	if _, ok := e.Tags["device"]; ok {
		t.Fatal("only browser and os are folded into tags")
	}
	// No tags object at all, still folded.
	var q sentryStorePayload
	_ = json.Unmarshal([]byte(`{"contexts":{"browser":{"name":"Firefox"}}}`), &q)
	if e := q.toErrorEvent("o", "p"); e.Tags["browser"] != "Firefox" {
		t.Fatalf("version omitted when empty: %v", e.Tags)
	}
}
