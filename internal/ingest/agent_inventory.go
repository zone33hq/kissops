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

// AgentInventoryHandler handles POST /v1/agent/inventory (12h + on startup).
type AgentInventoryHandler struct {
	tokens TokenLookup
	bus    domain.EventBus
}

func NewAgentInventoryHandler(tokens TokenLookup, bus domain.EventBus) *AgentInventoryHandler {
	return &AgentInventoryHandler{tokens: tokens, bus: bus}
}

func (h *AgentInventoryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	var inv domain.HostInventory
	if err := json.Unmarshal(body, &inv); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if inv.AgentID == "" {
		http.Error(w, "missing agent_id", http.StatusBadRequest)
		return
	}
	if inv.Timestamp.IsZero() {
		inv.Timestamp = time.Now().UTC()
	}
	inv.OrgID = tok.OrgID
	inv.ProjectID = tok.ProjectID

	if err := h.bus.PublishInventory(r.Context(), &inv); err != nil && !errors.Is(err, domain.ErrNotImplemented) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
