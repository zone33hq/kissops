// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeRoutingMeta struct {
	mu          sync.Mutex
	key         *domain.RoutingKey
	ingestToken *domain.IngestToken
	opens       []*domain.Alert
	resolves    []string

	// resolvePolicyErr, when set, is what ResolvePolicyForOpen returns.
	resolvePolicyErr error

	// lastRoutingKeyID captures what ResolvePolicyForOpen was last called
	// with, so a test can assert an ingest-token alert resolved policy with a
	// nil routing key (project policy, not a per-key override).
	lastRoutingKeyID *domain.RoutingKeyID
	// resolvePolicyForOpenCalls counts ResolvePolicyForOpen invocations, so a
	// test can tell "called with nil" apart from "never called" — the zero
	// value of lastRoutingKeyID is nil either way.
	resolvePolicyForOpenCalls int
	// ingestTokenLookups counts LookupIngestToken invocations, so a test can
	// assert the ingest-token path was (or, for a revoked routing key,
	// deliberately was NOT) consulted at all.
	ingestTokenLookups int
}

func (f *fakeRoutingMeta) LookupRoutingKey(_ context.Context, t string) (*domain.RoutingKey, error) {
	if f.key != nil && f.key.Token == t {
		return f.key, nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeRoutingMeta) LookupIngestToken(_ context.Context, t string) (*domain.IngestToken, error) {
	f.mu.Lock()
	f.ingestTokenLookups++
	f.mu.Unlock()
	if f.ingestToken != nil && f.ingestToken.Token == t {
		return f.ingestToken, nil
	}
	return nil, domain.ErrNotFound
}
func (f *fakeRoutingMeta) OpenAlert(_ context.Context, a *domain.Alert) (*domain.OpenAlertResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens = append(f.opens, a)
	return &domain.OpenAlertResult{Alert: a, Opened: true}, nil
}
func (f *fakeRoutingMeta) ResolveAlertByDedupKey(_ context.Context, _ domain.OrgID, _ domain.ProjectID, dedupKey string, _ time.Time, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolves = append(f.resolves, dedupKey)
	return nil
}

func (f *fakeRoutingMeta) LookupOpenAlertByDedup(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ string) (*domain.Alert, error) {
	return nil, domain.ErrNotFound
}

func (f *fakeRoutingMeta) RecordTimeline(_ context.Context, _ domain.AlertID, _ domain.OrgID, _ string, _, _ *domain.UserID, _ string, _ time.Time) error {
	return nil
}

// ResolvePolicyForOpen returns a fixed default policy ID so existing tests
// don't need to configure real policies.
func (f *fakeRoutingMeta) ResolvePolicyForOpen(_ context.Context, _ domain.OrgID, _ domain.ProjectID, rkID *domain.RoutingKeyID) (domain.EscalationPolicyID, error) {
	f.mu.Lock()
	f.lastRoutingKeyID = rkID
	f.resolvePolicyForOpenCalls++
	f.mu.Unlock()
	if f.resolvePolicyErr != nil {
		return "", f.resolvePolicyErr
	}
	return "ep_default", nil
}

func (f *fakeRoutingMeta) GetDefaultEscalationPolicy(_ context.Context, _ domain.OrgID) (*domain.EscalationPolicy, error) {
	return &domain.EscalationPolicy{ID: "ep_default", IsDefault: true}, nil
}

func TestAlertsHandler_OpenTrigger(t *testing.T) {
	meta := &fakeRoutingMeta{
		key: &domain.RoutingKey{Token: "rk_secret", OrgID: "o1", ProjectID: "p1"},
	}
	h := NewAlertsHandler(meta)
	body := `{"event_action":"trigger","dedup_key":"db-master","title":"DB master down","severity":"critical","summary":"5xx spike"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(meta.opens) != 1 || meta.opens[0].DedupKey != "db-master" {
		t.Fatalf("expected one open with dedup_key=db-master: %+v", meta.opens)
	}
	if meta.opens[0].Source != domain.AlertSourceIngest {
		t.Fatalf("source must be 'ingest': %s", meta.opens[0].Source)
	}
}

func TestAlertsHandler_Resolve(t *testing.T) {
	meta := &fakeRoutingMeta{
		key: &domain.RoutingKey{Token: "rk_secret", OrgID: "o1", ProjectID: "p1"},
	}
	h := NewAlertsHandler(meta)
	body := `{"event_action":"resolve","dedup_key":"db-master"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d", w.Code)
	}
	if len(meta.resolves) != 1 || meta.resolves[0] != "db-master" {
		t.Fatalf("expected one resolve, got %+v", meta.resolves)
	}
}

func TestAlertsHandler_BadToken(t *testing.T) {
	h := NewAlertsHandler(&fakeRoutingMeta{})
	body := `{"dedup_key":"k","title":"t","severity":"info"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer NOPE")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 got %d", w.Code)
	}
}

func TestAlertsHandler_RevokedKey(t *testing.T) {
	revoked := time.Now()
	meta := &fakeRoutingMeta{
		key: &domain.RoutingKey{Token: "rk_revoked", OrgID: "o1", ProjectID: "p1", RevokedAt: &revoked},
	}
	h := NewAlertsHandler(meta)
	body := `{"dedup_key":"k","title":"t","severity":"info"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_revoked")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key must 401, got %d", w.Code)
	}
}

func TestAlertsHandler_RejectsMissingDedup(t *testing.T) {
	meta := &fakeRoutingMeta{
		key: &domain.RoutingKey{Token: "rk_test", OrgID: "o1", ProjectID: "p1"},
	}
	h := NewAlertsHandler(meta)
	body := `{"title":"t","severity":"info"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400 got %d", w.Code)
	}
	respBody, _ := io.ReadAll(w.Body)
	if !strings.Contains(string(respBody), "dedup_key") {
		t.Fatalf("error should mention dedup_key: %s", respBody)
	}
	// extra: ensure JSON encoder is still importable
	_ = json.NewEncoder
}

// TestAlerts_IngestTokenUsesProjectPolicy is the "one secret" case: a token
// that LookupRoutingKey does not recognise is looked up as a project ingest
// token (same one errors/logs/backups already accept) instead, and the
// alert routes to the project's policy — ResolvePolicyForOpen must actually
// be called (a call counter, not just the nil check: lastRoutingKeyID starts
// nil too, so a nil check alone would pass vacuously if ResolvePolicyForOpen
// were never invoked) and with a nil routing key.
func TestAlerts_IngestTokenUsesProjectPolicy(t *testing.T) {
	meta := &fakeRoutingMeta{
		ingestToken: &domain.IngestToken{Token: "tok_demo", OrgID: "o1", ProjectID: "p1"},
	}
	h := NewAlertsHandler(meta)
	body := `{"event_action":"trigger","dedup_key":"db-master","title":"DB master down","severity":"critical"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok_demo")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(meta.opens) != 1 || meta.opens[0].OrgID != "o1" || meta.opens[0].ProjectID != "p1" {
		t.Fatalf("expected one open routed to o1/p1: %+v", meta.opens)
	}
	if meta.resolvePolicyForOpenCalls != 1 {
		t.Fatalf("ResolvePolicyForOpen calls = %d, want 1", meta.resolvePolicyForOpenCalls)
	}
	if meta.lastRoutingKeyID != nil {
		t.Fatalf("ResolvePolicyForOpen got a non-nil routing key id %q, want nil (project policy)", *meta.lastRoutingKeyID)
	}
}

// TestAlerts_IngestTokenLookingLikeRoutingKeyStillWorks is the regression
// case for the "rk_" prefix-dispatch bug: an ingest token is
// randID(24)+randID(24) base64url, whose alphabet contains r, k and _, so
// roughly 1 in 262,144 minted ingest tokens start with "rk_" by chance.
// Dispatch must be by lookup result (LookupRoutingKey misses, so it falls
// through to LookupIngestToken), not by sniffing the token string, or such a
// token would be permanently refused on the paging path.
func TestAlerts_IngestTokenLookingLikeRoutingKeyStillWorks(t *testing.T) {
	meta := &fakeRoutingMeta{
		ingestToken: &domain.IngestToken{Token: "rk_but_actually_an_ingest_token", OrgID: "o1", ProjectID: "p1"},
	}
	h := NewAlertsHandler(meta)
	body := `{"event_action":"trigger","dedup_key":"db-master","title":"DB master down","severity":"critical"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_but_actually_an_ingest_token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if meta.resolvePolicyForOpenCalls != 1 || meta.lastRoutingKeyID != nil {
		t.Fatalf("want ResolvePolicyForOpen called once with a nil routing key: calls=%d lastRoutingKeyID=%v",
			meta.resolvePolicyForOpenCalls, meta.lastRoutingKeyID)
	}
}

// TestAlerts_LegacyRoutingKeyWithoutRkPrefixStillWorks covers a routing key
// minted before any "rk_" prefix convention existed (or one that simply
// never got one) — it must still be found via LookupRoutingKey and take the
// per-key-override policy path, exactly like a modern "rk_"-prefixed key.
func TestAlerts_LegacyRoutingKeyWithoutRkPrefixStillWorks(t *testing.T) {
	meta := &fakeRoutingMeta{
		key: &domain.RoutingKey{ID: "key_legacy_id", Token: "legacy-token-no-prefix", OrgID: "o1", ProjectID: "p1"},
	}
	h := NewAlertsHandler(meta)
	body := `{"event_action":"trigger","dedup_key":"db-master","title":"DB master down","severity":"critical"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer legacy-token-no-prefix")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if meta.resolvePolicyForOpenCalls != 1 {
		t.Fatalf("ResolvePolicyForOpen calls = %d, want 1", meta.resolvePolicyForOpenCalls)
	}
	if meta.lastRoutingKeyID == nil || *meta.lastRoutingKeyID != "key_legacy_id" {
		t.Fatalf("ResolvePolicyForOpen routing key id = %v, want key_legacy_id", meta.lastRoutingKeyID)
	}
	if meta.ingestTokenLookups != 0 {
		t.Fatalf("ingest token lookup consulted for a token that matched a routing key: %d calls", meta.ingestTokenLookups)
	}
}

// TestAlerts_UnknownRkPrefixedToken401 covers an "rk_"-prefixed token that
// matches neither a routing key nor an ingest token — still a plain 401, not
// a panic or a routing-key-specific message assumed just because of the
// prefix (dispatch no longer looks at the prefix at all).
func TestAlerts_UnknownRkPrefixedToken401(t *testing.T) {
	h := NewAlertsHandler(&fakeRoutingMeta{})
	body := `{"dedup_key":"k","title":"t","severity":"info"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_totally_unknown")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 got %d", w.Code)
	}
}

// TestAlerts_UnknownToken401 covers a token that is neither a known routing
// key nor a known ingest token.
func TestAlerts_UnknownToken401(t *testing.T) {
	h := NewAlertsHandler(&fakeRoutingMeta{})
	body := `{"dedup_key":"k","title":"t","severity":"info"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok_unknown")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 got %d", w.Code)
	}
}

// TestAlerts_RevokedRoutingKeyStill401 pins that the refactor did not loosen
// the routing-key path: a revoked routing key is still refused outright,
// with NO fallback to the ingest-token lookup — a revoked key must not be
// rescuable by also matching as some other kind of credential.
func TestAlerts_RevokedRoutingKeyStill401(t *testing.T) {
	revoked := time.Now()
	meta := &fakeRoutingMeta{
		key: &domain.RoutingKey{Token: "rk_gone", OrgID: "o1", ProjectID: "p1", RevokedAt: &revoked},
	}
	h := NewAlertsHandler(meta)
	body := `{"dedup_key":"k","title":"t","severity":"info"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_gone")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked routing key must 401, got %d", w.Code)
	}
	if len(meta.opens) != 0 {
		t.Fatalf("revoked routing key must not open an alert: %+v", meta.opens)
	}
	if meta.ingestTokenLookups != 0 {
		t.Fatalf("revoked routing key must not fall through to the ingest token lookup: %d calls", meta.ingestTokenLookups)
	}
}
