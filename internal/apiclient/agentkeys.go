// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"net/http"
	"net/url"
)

// AgentKey mirrors internal/web/handlers.agentKeyJSON. Times are RFC3339
// strings on the wire.
type AgentKey struct {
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

// AgentKeyRequest is the key POST /api/v1/agent-keys creates. Projects are
// slugs or ids; an empty Access or Privacy means read or pseudonymize.
type AgentKeyRequest struct {
	Name     string   `json:"name"`
	Projects []string `json:"projects"`
	Signals  []string `json:"signals"`
	Access   string   `json:"access,omitempty"`
	Privacy  string   `json:"privacy,omitempty"`
	Days     int      `json:"days"`
}

// ListAgentKeys lists the caller's agent keys, or every key in the org for an
// owner or admin. It needs a session: an API key gets 403.
func (c *Client) ListAgentKeys(ctx context.Context) ([]AgentKey, error) {
	var r struct {
		AgentKeys []AgentKey `json:"agent_keys"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/agent-keys", nil, &r)
	return r.AgentKeys, err
}

// CreateAgentKey creates a personal agent key and returns its kagt_ token,
// which the server returns this once and never again.
func (c *Client) CreateAgentKey(ctx context.Context, req AgentKeyRequest) (token string, key *AgentKey, err error) {
	var r struct {
		AgentKey AgentKey `json:"agent_key"`
		Token    string   `json:"token"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/agent-keys", req, &r); err != nil {
		return "", nil, err
	}
	return r.Token, &r.AgentKey, nil
}

// RevokeAgentKey revokes agent key id: the caller's own, or any key for an
// owner or admin. Anything else is a 404.
func (c *Client) RevokeAgentKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/agent-keys/"+url.PathEscape(id), nil, nil)
}
