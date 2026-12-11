// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// AgentHardwareHandler handles POST /v1/agent/hardware (every 5 min).
type AgentHardwareHandler struct {
	tokens TokenLookup
	hosts  HostSeenStore
	bus    domain.EventBus
}

func NewAgentHardwareHandler(tokens TokenLookup, hosts HostSeenStore, bus domain.EventBus) *AgentHardwareHandler {
	return &AgentHardwareHandler{tokens: tokens, hosts: hosts, bus: bus}
}

func (h *AgentHardwareHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	var hc domain.HardwareCheck
	if err := json.Unmarshal(body, &hc); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if hc.AgentID == "" {
		http.Error(w, "missing agent_id", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	if hc.Timestamp.IsZero() {
		hc.Timestamp = now
	}
	hc.OrgID = tok.OrgID
	hc.ProjectID = tok.ProjectID

	if _, err := h.hosts.UpsertHostSeen(r.Context(), tok.OrgID, tok.ProjectID, hc.AgentID, hc.Hostname, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := h.bus.PublishHardware(r.Context(), &hc); err != nil && !errors.Is(err, domain.ErrNotImplemented) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
