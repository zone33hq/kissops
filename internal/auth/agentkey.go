// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// The agent key rate limit: a token bucket per key, 60 a minute with bursts
// of 20, in memory.
const (
	AgentRatePerMinute = 60
	AgentRateBurst     = 20
)

// AgentKeyStore is the narrow store subset AgentKeyMiddleware needs.
type AgentKeyStore interface {
	LookupAgentKeyByHash(ctx context.Context, hash string, now time.Time) (*domain.AgentPrincipal, error)
	TouchAgentKey(ctx context.Context, orgID domain.OrgID, id domain.AgentKeyID, at time.Time) error
	OrgPrivacySecret(ctx context.Context, orgID domain.OrgID) ([]byte, error)
}

// AgentRequest is what an authenticated call to /api/v1/agent/* carries.
type AgentRequest struct {
	Principal domain.AgentPrincipal
	Scope     domain.AgentScope
	// Lens pseudonymizes the response. Nil for a raw key.
	Lens *privacy.Lens
}

type agentCtxKey int

const (
	agentCtxRequest agentCtxKey = iota
	agentCtxCall
)

// AgentFromContext returns the agent request AgentKeyMiddleware stored.
func AgentFromContext(ctx context.Context) (*AgentRequest, bool) {
	ag, ok := ctx.Value(agentCtxRequest).(*AgentRequest)
	return ag, ok && ag != nil
}

// WithAgentForTest stores ag the way AgentKeyMiddleware does. Tests only.
func WithAgentForTest(ctx context.Context, ag *AgentRequest) context.Context {
	return context.WithValue(tenant.With(ctx, ag.Principal.Key.OrgID), agentCtxRequest, ag)
}

// AgentError is the body of every agent API error.
type AgentError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Signal  string `json:"signal,omitempty"`
}

// WriteAgentJSON writes a complete JSON body with its Content-Length, so the
// client has the whole response before the audit row is inserted.
func WriteAgentJSON(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// WriteAgentError writes e as the JSON error body.
func WriteAgentError(w http.ResponseWriter, status int, e AgentError) {
	b, _ := json.Marshal(e)
	WriteAgentJSON(w, status, b)
}

// AgentLimiter is a token bucket per agent key.
type AgentLimiter struct {
	mu        sync.Mutex
	perSecond float64
	burst     float64
	buckets   map[domain.AgentKeyID]*agentBucket
	lastSweep time.Time
}

type agentBucket struct {
	tokens float64
	at     time.Time
}

// NewAgentLimiter allows perMinute calls a minute per key, burst at once.
func NewAgentLimiter(perMinute, burst int) *AgentLimiter {
	return &AgentLimiter{
		perSecond: float64(perMinute) / 60,
		burst:     float64(burst),
		buckets:   map[domain.AgentKeyID]*agentBucket{},
	}
}

// Allow takes one token from id's bucket at now.
func (l *AgentLimiter) Allow(id domain.AgentKeyID, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	b, ok := l.buckets[id]
	if !ok {
		b = &agentBucket{tokens: l.burst, at: now}
		l.buckets[id] = b
	}
	if elapsed := now.Sub(b.at).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.perSecond)
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep forgets buckets that have refilled completely, at most once a
// minute, so keys that stopped calling do not stay in memory.
func (l *AgentLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < time.Minute {
		return
	}
	full := time.Duration(l.burst / l.perSecond * float64(time.Second))
	for id, b := range l.buckets {
		if now.Sub(b.at) >= full {
			delete(l.buckets, id)
		}
	}
	l.lastSweep = now
}

// agentPolicy is the org-level cap on agent keys. v1 has no org setting; the
// enterprise org policy, sensitive projects and the D10 switch are read here.
func agentPolicy(_ context.Context, _ domain.OrgID) domain.AgentPolicy {
	return domain.AgentPolicyAllowAll
}

// AgentKeyMiddleware authenticates /api/v1/agent/* with a
// "Authorization: Bearer kagt_…" header and nothing else: no cookie is read,
// and a kops_ key or a session is a 401 here. On every call it re-reads the
// key and its creator's membership (no cache), rate limits per key, computes
// the effective scope, builds the Lens for a pseudonymized key and stamps
// last_used_at at most once a minute. The request context is bound to the
// key's org.
func AgentKeyMiddleware(store AgentKeyStore, limiter *AgentLimiter, now func() time.Time) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := bearerToken(r)
			if !strings.HasPrefix(tok, "kagt_") {
				WriteAgentError(w, http.StatusUnauthorized, AgentError{Error: "unauthorized",
					Message: "an agent key is required: Authorization: Bearer kagt_…"})
				return
			}
			at := now().UTC()
			p, err := store.LookupAgentKeyByHash(r.Context(), domain.HashAPIKey(tok), at)
			if errors.Is(err, domain.ErrNotFound) {
				WriteAgentError(w, http.StatusUnauthorized, AgentError{Error: "unauthorized",
					Message: "unknown, expired or revoked agent key"})
				return
			}
			if err != nil {
				slog.Error("agent auth: key lookup failed", "err", err)
				WriteAgentError(w, http.StatusInternalServerError, AgentError{Error: "internal", Message: "could not check the agent key"})
				return
			}
			ctx := tenant.With(r.Context(), p.Key.OrgID)
			call := agentCallFrom(ctx)
			if call != nil {
				call.principal = p
			}
			if !limiter.Allow(p.Key.ID, at) {
				w.Header().Set("Retry-After", "1")
				WriteAgentError(w, http.StatusTooManyRequests, AgentError{Error: "rate_limited",
					Message: "agent keys are limited to 60 requests a minute"})
				return
			}
			ag := &AgentRequest{Principal: *p, Scope: domain.EffectiveScope(p.Key, p.Creator, agentPolicy(ctx, p.Key.OrgID))}
			if ag.Scope.Privacy != domain.AgentPrivacyRaw {
				secret, err := store.OrgPrivacySecret(ctx, p.Key.OrgID)
				if err != nil {
					slog.Error("agent auth: privacy secret lookup failed", "org", p.Key.OrgID, "err", err)
					WriteAgentError(w, http.StatusInternalServerError, AgentError{Error: "internal", Message: "could not load the privacy secret"})
					return
				}
				ag.Lens = privacy.NewLens(secret)
			}
			if call != nil {
				call.agent = ag
			}
			if p.Key.LastUsedAt == nil || at.Sub(*p.Key.LastUsedAt) >= time.Minute {
				if err := store.TouchAgentKey(ctx, p.Key.OrgID, p.Key.ID, at); err != nil {
					slog.Warn("agent auth: touch failed, last_used_at not updated", "org", p.Key.OrgID, "agent_key", p.Key.ID, "err", err)
				}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, agentCtxRequest, ag)))
		})
	}
}
