// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// HostSeenStore is the minimal MetaStore slice the agent ingest handlers need
// to stamp last-seen + hostname on every payload.
type HostSeenStore interface {
	UpsertHostSeen(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, agentID, hostname string, at time.Time) (bool, error)
}

// AgentMetricsHandler handles POST /v1/agent/metrics from the vitals agent.
type AgentMetricsHandler struct {
	tokens TokenLookup
	hosts  HostSeenStore
	bus    domain.EventBus
}

func NewAgentMetricsHandler(tokens TokenLookup, hosts HostSeenStore, bus domain.EventBus) *AgentMetricsHandler {
	return &AgentMetricsHandler{tokens: tokens, hosts: hosts, bus: bus}
}

func (h *AgentMetricsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := extractToken(r)
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	tok, err := h.tokens.LookupIngestToken(r.Context(), token)
	if err != nil || tok == nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	if !requireServerToken(w, tok) {
		return
	}
	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), tok.OrgID)
	r = r.WithContext(ctx)

	body, err := readBody(r)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	var batch domain.MetricsBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if batch.AgentID == "" {
		http.Error(w, "missing agent_id", http.StatusBadRequest)
		return
	}
	if len(batch.Metrics) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	now := time.Now().UTC()
	if _, err := h.hosts.UpsertHostSeen(r.Context(), tok.OrgID, tok.ProjectID, batch.AgentID, batch.Hostname, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	samples := make([]domain.SystemMetric, 0, len(batch.Metrics))
	for _, s := range batch.Metrics {
		ts := s.Timestamp
		if ts.IsZero() {
			ts = now
		}
		samples = append(samples, domain.SystemMetric{
			OrgID:      tok.OrgID,
			ProjectID:  tok.ProjectID,
			AgentID:    batch.AgentID,
			Host:       batch.Hostname,
			Timestamp:  ts.UTC(),
			CPUPct:     s.CPUPct,
			MemPct:     s.MemPct,
			SwapPct:    s.SwapPct,
			DiskPct:    s.DiskPct,
			InodesPct:  s.InodesPct,
			LoadAvg1:   s.LoadAvg1,
			LoadAvg5:   s.LoadAvg5,
			LoadAvg15:  s.LoadAvg15,
			NetRxBps:   s.NetRxBps,
			NetTxBps:   s.NetTxBps,
			Containers: s.Containers,
		})
	}
	if err := h.bus.PublishMetrics(r.Context(), samples); err != nil && !errors.Is(err, domain.ErrNotImplemented) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
