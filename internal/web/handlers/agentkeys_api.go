// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// AgentKeysAPI serves /api/v1/agent-keys: a member's personal agent keys over
// a password session, for `kissops-cli agent-key`. internal/app/authz.go puts the
// routes at viewer in routeRoles and under humanOnlyPrefixes, so a kops_ API
// key is refused before a handler runs, and no kagt_ key authenticates on
// this chain. D8's ceilings and the owner-or-admin revoke rule are checked in
// the shared core (agentkeys.go).
type AgentKeysAPI struct {
	meta AgentKeysMeta
	now  func() time.Time
}

// NewAgentKeysAPI wires the agent keys JSON API.
func NewAgentKeysAPI(meta AgentKeysMeta) *AgentKeysAPI {
	return &AgentKeysAPI{meta: meta, now: time.Now}
}

type agentKeyJSON struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Prefix         string   `json:"prefix"`
	Owner          string   `json:"owner"`
	Projects       []string `json:"projects"`
	HiddenProjects int      `json:"hidden_projects,omitempty"`
	Signals        []string `json:"signals"`
	Access         string   `json:"access"`
	Privacy        string   `json:"privacy"`
	Status         string   `json:"status"`
	Reduced        bool     `json:"reduced"`
	CreatedAt      string   `json:"created_at"`
	ExpiresAt      string   `json:"expires_at"`
	LastUsedAt     *string  `json:"last_used_at,omitempty"`
}

func toAgentKeyJSON(row agentKeyRow) agentKeyJSON {
	k := row.Key
	j := agentKeyJSON{
		ID: string(k.ID), Name: k.Name, Prefix: k.Prefix, Owner: row.Owner,
		Projects: append([]string{}, row.Projects...), HiddenProjects: row.Hidden,
		Signals: append([]string{}, k.Grant.Signals...), Access: string(k.Grant.Access), Privacy: string(k.Grant.Privacy),
		Status: row.Status, Reduced: row.Reduced,
		CreatedAt: k.CreatedAt.UTC().Format(time.RFC3339), ExpiresAt: k.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if k.LastUsedAt != nil {
		s := k.LastUsedAt.UTC().Format(time.RFC3339)
		j.LastUsedAt = &s
	}
	return j
}

// List is GET /api/v1/agent-keys: the caller's keys, or every key in the org
// for an owner or admin.
func (a *AgentKeysAPI) List(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	rows, err := listAgentKeys(r.Context(), a.meta, v, a.now().UTC())
	if err != nil {
		slog.Error("agent keys: list failed", "org", v.OrgID, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "could not list agent keys")
		return
	}
	out := make([]agentKeyJSON, 0, len(rows))
	for _, row := range rows {
		out = append(out, toAgentKeyJSON(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent_keys": out})
}

// Create is POST /api/v1/agent-keys. A refused grant is a 400 naming the
// reason; a created key comes back with its token, this once, uncached.
func (a *AgentKeysAPI) Create(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	var req agentKeyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	k, token, err := mintAgentKey(r.Context(), a.meta, v, req, a.now().UTC())
	switch {
	case errors.Is(err, domain.ErrAgentGrant):
		writeJSONError(w, http.StatusBadRequest, agentGrantMessage(err))
		return
	case err != nil:
		slog.Error("agent keys: create failed", "org", v.OrgID, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "could not create the agent key")
		return
	}
	row := agentKeyRow{Key: *k, Owner: v.Email, Status: domain.AgentKeyActive, CanRevoke: true}
	slugs := slugsByID(v.Visible)
	for _, p := range k.Grant.ProjectIDs {
		row.Projects = append(row.Projects, slugs[p])
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"agent_key": toAgentKeyJSON(row), "token": token})
}

// Revoke is DELETE /api/v1/agent-keys/{id}: 204 for the key's owner or an
// owner or admin, 404 for anyone else and for a key that does not exist.
func (a *AgentKeysAPI) Revoke(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	err := revokeAgentKey(r.Context(), a.meta, v, domain.AgentKeyID(r.PathValue("id")), a.now().UTC())
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "agent key not found")
	case err != nil:
		slog.Error("agent keys: revoke failed", "org", v.OrgID, "agent_key", r.PathValue("id"), "err", err)
		writeJSONError(w, http.StatusInternalServerError, "could not revoke the agent key")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
