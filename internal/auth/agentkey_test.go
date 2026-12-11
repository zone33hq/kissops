// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type fakeAgentStore struct {
	principals map[string]*domain.AgentPrincipal // by hash
	touched    int
	secretCtx  context.Context
	secretErr  error
}

func (f *fakeAgentStore) LookupAgentKeyByHash(_ context.Context, hash string, _ time.Time) (*domain.AgentPrincipal, error) {
	if p, ok := f.principals[hash]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeAgentStore) TouchAgentKey(context.Context, domain.OrgID, domain.AgentKeyID, time.Time) error {
	f.touched++
	return nil
}

func (f *fakeAgentStore) OrgPrivacySecret(ctx context.Context, _ domain.OrgID) ([]byte, error) {
	f.secretCtx = ctx
	if f.secretErr != nil {
		return nil, f.secretErr
	}
	return []byte("0123456789abcdef0123456789abcdef"), nil
}

// FailSecret makes OrgPrivacySecret return err instead of the fixture
// secret — a store whose privacy secret is unreadable (M2).
func (f *fakeAgentStore) FailSecret(err error) *fakeAgentStore {
	f.secretErr = err
	return f
}

const testAgentToken = "kagt_" + "TESTONLY000000000000000000000000"

func newFakeAgentStore(privacyMode domain.AgentPrivacy, role string, lastUsed *time.Time) *fakeAgentStore {
	return &fakeAgentStore{principals: map[string]*domain.AgentPrincipal{
		domain.HashAPIKey(testAgentToken): {
			Key: domain.AgentKey{
				ID: "agk_1", OrgID: "org_1", CreatedBy: "u_1", LastUsedAt: lastUsed,
				Grant: domain.AgentGrant{
					ProjectIDs: []domain.ProjectID{"p_a"}, Signals: []string{domain.SignalErrors},
					Access: domain.AgentAccessRead, Privacy: privacyMode,
				},
			},
			Creator:      domain.MemberRights{Role: role},
			CreatorEmail: "dev@example.com",
		},
	}}
}

func serveAgent(t *testing.T, store AgentKeyStore, limiter *AgentLimiter, auth string, cookie bool) (*httptest.ResponseRecorder, *AgentRequest) {
	t.Helper()
	var seen *AgentRequest
	h := AgentKeyMiddleware(store, limiter, time.Now)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = AgentFromContext(r.Context())
		if org, ok := tenant.From(r.Context()); !ok || org != "org_1" {
			t.Errorf("tenant scope = %q, %v; want org_1", org, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/whoami", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if cookie {
		req.AddCookie(&http.Cookie{Name: "sess", Value: "a-valid-looking-session"})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec, seen
}

func TestAgentKeyMiddlewareRefusesEverythingButAKnownAgentKey(t *testing.T) {
	store := newFakeAgentStore(domain.AgentPrivacyPseudonymize, domain.RoleViewer, nil)
	for name, auth := range map[string]string{
		"no header":         "",
		"session cookie":    "",
		"kops api key":      "Bearer kops_" + "TESTONLY000000000000000000000000",
		"unknown agent key": "Bearer kagt_" + "TESTONLY999999999999999999999999",
		"basic auth":        "Basic a2FndF94Og==",
	} {
		rec, seen := serveAgent(t, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), auth, name == "session cookie")
		if rec.Code != http.StatusUnauthorized || seen != nil {
			t.Errorf("%s: status %d (handler ran: %v), want 401", name, rec.Code, seen != nil)
		}
		if !strings.Contains(rec.Body.String(), `"error":"unauthorized"`) {
			t.Errorf("%s: body %s", name, rec.Body.String())
		}
	}
}

func TestAgentKeyMiddlewareBuildsScopeAndLens(t *testing.T) {
	store := newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, nil)
	rec, seen := serveAgent(t, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), "Bearer "+testAgentToken, false)
	if rec.Code != http.StatusNoContent || seen == nil {
		t.Fatalf("status %d, want 204 with an agent in context", rec.Code)
	}
	if seen.Scope.Privacy != domain.AgentPrivacyRaw || seen.Lens != nil {
		t.Errorf("admin raw key: privacy %s, lens %v; want raw and no lens", seen.Scope.Privacy, seen.Lens)
	}

	// The same key once its creator is a responder: raw degrades, Lens on.
	store = newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleResponder, nil)
	_, seen = serveAgent(t, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), "Bearer "+testAgentToken, false)
	if seen.Scope.Privacy != domain.AgentPrivacyPseudonymize || seen.Lens == nil {
		t.Errorf("responder raw key: privacy %s, lens %v; want pseudonymize with a lens", seen.Scope.Privacy, seen.Lens)
	}
	if org, ok := tenant.From(store.secretCtx); !ok || org != "org_1" {
		t.Errorf("OrgPrivacySecret ran unscoped")
	}
}

func TestAgentKeyMiddlewareTouchesAtMostOnceAMinute(t *testing.T) {
	recent := time.Now().Add(-10 * time.Second)
	store := newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, &recent)
	serveAgent(t, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), "Bearer "+testAgentToken, false)
	if store.touched != 0 {
		t.Errorf("used 10s ago: touched %d times, want 0", store.touched)
	}
	old := time.Now().Add(-2 * time.Minute)
	store = newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, &old)
	serveAgent(t, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), "Bearer "+testAgentToken, false)
	if store.touched != 1 {
		t.Errorf("used 2m ago: touched %d times, want 1", store.touched)
	}
}

func TestAgentKeyMiddlewareRateLimits(t *testing.T) {
	store := newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, nil)
	limiter := NewAgentLimiter(AgentRatePerMinute, AgentRateBurst)
	var limited int
	for i := 0; i < AgentRateBurst+5; i++ {
		rec, _ := serveAgent(t, store, limiter, "Bearer "+testAgentToken, false)
		if rec.Code == http.StatusTooManyRequests {
			limited++
			if !strings.Contains(rec.Body.String(), `"error":"rate_limited"`) {
				t.Fatalf("429 body %s", rec.Body.String())
			}
		}
	}
	if limited == 0 {
		t.Fatalf("%d rapid calls were never limited", AgentRateBurst+5)
	}
}

func TestAgentLimiterRefills(t *testing.T) {
	l := NewAgentLimiter(60, 2)
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 2; i++ {
		if !l.Allow("k", now) {
			t.Fatalf("call %d inside the burst was refused", i)
		}
	}
	if l.Allow("k", now) {
		t.Fatal("burst of 2 not enforced")
	}
	if !l.Allow("k", now.Add(time.Second)) {
		t.Fatal("one token should refill after a second at 60/min")
	}
	if !l.Allow("other", now) {
		t.Fatal("buckets are not per key")
	}
	// A key idle long enough to refill is forgotten on the next sweep.
	l.Allow("k", now.Add(2*time.Minute))
	if _, ok := l.buckets["other"]; ok {
		t.Fatal("idle full bucket was not swept")
	}
}
