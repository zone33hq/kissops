// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeBus struct {
	events []domain.ErrorEvent
	txs    []domain.TransactionEvent
}

func (f *fakeBus) PublishError(ctx context.Context, e *domain.ErrorEvent) error {
	f.events = append(f.events, *e)
	return nil
}
func (f *fakeBus) PublishLogs(ctx context.Context, batch []domain.LogEvent) error { return nil }
func (f *fakeBus) PublishMetrics(ctx context.Context, batch []domain.SystemMetric) error {
	return nil
}
func (f *fakeBus) PublishPing(ctx context.Context, p *domain.PingEvent) error            { return nil }
func (f *fakeBus) PublishHardware(ctx context.Context, h *domain.HardwareCheck) error    { return nil }
func (f *fakeBus) PublishInventory(ctx context.Context, inv *domain.HostInventory) error { return nil }
func (f *fakeBus) PublishTransaction(ctx context.Context, t *domain.TransactionEvent) error {
	f.txs = append(f.txs, *t)
	return nil
}

type fakeTokenLookup struct {
	tok   *domain.IngestToken
	calls int // how many times the store was actually queried
}

func (f *fakeTokenLookup) LookupIngestToken(ctx context.Context, token string) (*domain.IngestToken, error) {
	f.calls++
	if f.tok == nil || f.tok.Token != token {
		return nil, domain.ErrNotFound
	}
	return f.tok, nil
}

type fakeHasher struct{}

func (fakeHasher) HashError(e *domain.ErrorEvent) string { return "fixed_group_key" }

func samplePayload(eventID string) []byte {
	body := map[string]any{
		"event_id":    eventID,
		"timestamp":   time.Now().UTC().Format(time.RFC3339Nano),
		"level":       "error",
		"platform":    "python",
		"message":     "something broke",
		"server_name": "demo-1",
		"environment": "dev",
		"release":     "v0.0.1",
		"exception": map[string]any{
			"values": []any{map[string]any{
				"type":  "KeyError",
				"value": "order missing",
				"stacktrace": map[string]any{
					"frames": []any{map[string]any{
						"function":     "handle",
						"filename":     "shop/views.py",
						"lineno":       42,
						"in_app":       true,
						"context_line": "raise KeyError('order missing')",
					}},
				},
			}},
		},
		"tags": map[string]any{"route": "/api/orders/"},
	}
	b, _ := json.Marshal(body)
	return b
}

func TestSentryHandler_HappyPath(t *testing.T) {
	bus := &fakeBus{}
	tok := &domain.IngestToken{Token: "pubkey", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

	req := httptest.NewRequest(http.MethodPost, "/api/1/store/", bytes.NewReader(samplePayload("evt_a")))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key=pubkey, sentry_client=test/1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status: want 202, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(bus.events) != 1 {
		t.Fatalf("want 1 event published, got %d", len(bus.events))
	}
	e := bus.events[0]
	if e.GroupKey != "fixed_group_key" {
		t.Fatalf("GroupKey not set by hasher: %q", e.GroupKey)
	}
	if e.OrgID != "org_1" || e.ProjectID != "p_1" {
		t.Fatalf("tenant not stamped from token: %+v", e)
	}
	if e.ID != "evt_a" {
		t.Fatalf("event_id not threaded: %q", e.ID)
	}
	if e.ExcType != "KeyError" || len(e.StackTrace) != 1 || e.StackTrace[0].Filename != "shop/views.py" {
		t.Fatalf("payload not parsed: %+v", e)
	}
}

func TestSentryHandler_RejectsUnknownToken(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{}, bus, fakeHasher{})

	req := httptest.NewRequest(http.MethodPost, "/api/1/store/", bytes.NewReader(samplePayload("evt_a")))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=nope")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status: want 401, got %d", rec.Code)
	}
	if len(bus.events) != 0 {
		t.Fatalf("bus must not be called: %+v", bus.events)
	}
}

func TestSentryHandler_RejectsMissingAuth(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{}, bus, fakeHasher{})
	req := httptest.NewRequest(http.MethodPost, "/api/1/store/", bytes.NewReader(samplePayload("evt_a")))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status: want 401, got %d", rec.Code)
	}
}

// buildEnvelope assembles a one-item Sentry envelope: envelope header,
// item header (with explicit length), then the item body.
func buildEnvelope(t *testing.T, itemType string, body map[string]any) []byte {
	t.Helper()
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	itemHdr, err := json.Marshal(map[string]any{"type": itemType, "length": len(bodyBytes)})
	if err != nil {
		t.Fatalf("marshal item header: %v", err)
	}
	var buf bytes.Buffer
	buf.WriteString("{}\n") // envelope header
	buf.Write(itemHdr)
	buf.WriteByte('\n')
	buf.Write(bodyBytes)
	buf.WriteByte('\n')
	return buf.Bytes()
}

func TestSentryHandler_TransactionEnvelope_HTTPServer(t *testing.T) {
	bus := &fakeBus{}
	tok := &domain.IngestToken{Token: "pubkey", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

	envelope := buildEnvelope(t, "transaction", map[string]any{
		"event_id":        "tx_a",
		"transaction":     "GET /users/:id",
		"type":            "transaction",
		"start_timestamp": 1715000000.000,
		"timestamp":       1715000000.150, // 150ms
		"contexts": map[string]any{
			"trace":    map[string]any{"op": "http.server"},
			"response": map[string]any{"status_code": 200},
		},
		"request": map[string]any{"method": "GET"},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/", bytes.NewReader(envelope))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key=pubkey")
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status: want 202, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(bus.events) != 0 {
		t.Fatalf("no ErrorEvent expected, got %+v", bus.events)
	}
	if len(bus.txs) != 1 {
		t.Fatalf("want 1 TransactionEvent, got %d", len(bus.txs))
	}
	tx := bus.txs[0]
	if tx.Name != "GET /users/:id" || tx.Method != "GET" {
		t.Fatalf("route/method not threaded: %+v", tx)
	}
	if tx.DurationMs != 150 {
		t.Fatalf("duration_ms = %d, want 150", tx.DurationMs)
	}
	if tx.StatusCode != 200 {
		t.Fatalf("status_code = %d, want 200", tx.StatusCode)
	}
	if tx.OrgID != "org_1" || tx.ProjectID != "p_1" {
		t.Fatalf("tenant not stamped from token: %+v", tx)
	}
}

// TestSentryHandler_TransactionEnvelope_ISOTimestamps mirrors what the Sentry
// SDK 2.x actually sends on the wire: timestamps as RFC3339Nano strings, not
// floats. Earlier iterations of the transaction parser declared these fields
// as float64 and silently rejected every real envelope with a 400.
func TestSentryHandler_TransactionEnvelope_ISOTimestamps(t *testing.T) {
	bus := &fakeBus{}
	tok := &domain.IngestToken{Token: "pubkey", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

	start := time.Date(2026, 5, 15, 10, 0, 0, 0, time.UTC)
	end := start.Add(275 * time.Millisecond)

	envelope := buildEnvelope(t, "transaction", map[string]any{
		"event_id":        "tx_iso",
		"transaction":     "POST /orders",
		"type":            "transaction",
		"start_timestamp": start.Format(time.RFC3339Nano),
		"timestamp":       end.Format(time.RFC3339Nano),
		"contexts": map[string]any{
			"trace":    map[string]any{"op": "http.server"},
			"response": map[string]any{"status_code": 201},
		},
		"request": map[string]any{"method": "POST"},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/", bytes.NewReader(envelope))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key=pubkey")
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status: want 202, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(bus.txs) != 1 {
		t.Fatalf("want 1 TransactionEvent, got %d", len(bus.txs))
	}
	tx := bus.txs[0]
	if tx.DurationMs != 275 {
		t.Fatalf("duration_ms = %d, want 275", tx.DurationMs)
	}
	if !tx.Timestamp.Equal(end) {
		t.Fatalf("timestamp = %v, want %v", tx.Timestamp, end)
	}
}

func TestSentryHandler_TransactionEnvelope_DropsNonHTTPServer(t *testing.T) {
	bus := &fakeBus{}
	tok := &domain.IngestToken{Token: "pubkey", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

	envelope := buildEnvelope(t, "transaction", map[string]any{
		"event_id":        "tx_b",
		"transaction":     "celery.process_order",
		"type":            "transaction",
		"start_timestamp": 1715000000.000,
		"timestamp":       1715000000.500,
		"contexts": map[string]any{
			"trace": map[string]any{"op": "queue.task"},
		},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/", bytes.NewReader(envelope))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key=pubkey")
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status: want 202, got %d", rec.Code)
	}
	if len(bus.txs) != 0 {
		t.Fatalf("expected non-http.server transaction to be dropped, got %+v", bus.txs)
	}
}

// TestSentryExceptionWrapper_AcceptsBothShapes covers the Sentry protocol's
// two legal encodings of the `exception` field: Python/Node/Ruby's
// {"values": [...]} object, and sentry-go's bare [...] array
// (github.com/getsentry/sentry-go's Event.Exception field marshals with no
// wrapper). Both must decode to the same .Values.
func TestSentryExceptionWrapper_AcceptsBothShapes(t *testing.T) {
	wrapped := []byte(`{"values":[{"type":"KeyError","value":"'missing'"}]}`)
	bare := []byte(`[{"type":"KeyError","value":"'missing'"}]`)

	var fromWrapped, fromBare sentryExceptionWrapper
	if err := json.Unmarshal(wrapped, &fromWrapped); err != nil {
		t.Fatalf("unmarshal wrapped shape: %v", err)
	}
	if err := json.Unmarshal(bare, &fromBare); err != nil {
		t.Fatalf("unmarshal bare shape: %v", err)
	}

	if !reflect.DeepEqual(fromWrapped.Values, fromBare.Values) {
		t.Fatalf("decoded values differ:\nwrapped: %+v\nbare:    %+v", fromWrapped.Values, fromBare.Values)
	}
	if len(fromWrapped.Values) != 1 || fromWrapped.Values[0].Type != "KeyError" {
		t.Fatalf("unexpected decode: %+v", fromWrapped.Values)
	}

	var fromNull sentryExceptionWrapper
	if err := json.Unmarshal([]byte(`null`), &fromNull); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if fromNull.Values != nil {
		t.Fatalf("null exception field should decode to nil Values, got %+v", fromNull.Values)
	}
}

// TestSentryStorePayload_ToErrorEvent_ChainedExceptionUsesLastValue documents
// the deliberate grouping decision (accepted pre-release): when a payload carries more
// than one exception value — a chained/unwrapped error — the LAST value is
// the one actually raised and is what toErrorEvent surfaces, not the first
// (root cause). This is a Python-style {"values": [...]} payload rather than
// sentry-go's bare-array shape because the decision is about value
// *selection*, independent of which wire shape produced the slice.
func TestSentryStorePayload_ToErrorEvent_ChainedExceptionUsesLastValue(t *testing.T) {
	raw := []byte(`{
		"event_id": "chain1",
		"platform": "python",
		"exception": {
			"values": [
				{"type": "KeyError", "value": "'x'", "stacktrace": {"frames": [
					{"function": "f1", "filename": "a.py", "lineno": 1, "in_app": true}
				]}},
				{"type": "ValueError", "value": "bad order", "stacktrace": {"frames": [
					{"function": "f2", "filename": "b.py", "lineno": 2, "in_app": true},
					{"function": "f3", "filename": "c.py", "lineno": 3, "in_app": true}
				]}}
			]
		}
	}`)
	var p sentryStorePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	ev := p.toErrorEvent(domain.OrgID("org1"), domain.ProjectID("p1"))

	if ev.ExcType != "ValueError" {
		t.Errorf("ExcType = %q, want %q (the raised exception, last in the chain)", ev.ExcType, "ValueError")
	}
	if ev.ExcValue != "bad order" {
		t.Errorf("ExcValue = %q, want %q", ev.ExcValue, "bad order")
	}
	if len(ev.StackTrace) != 2 {
		t.Errorf("frames = %d, want 2 (the last value's frames, not the root cause's 1)", len(ev.StackTrace))
	}
}
