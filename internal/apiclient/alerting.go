// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"net/http"
	"time"
)

// Channel mirrors internal/web/handlers.channelListItem: capitalised keys, and
// no config — Destination is a redacted one-liner (a webhook's preset and
// host, an email address) — except Params, tagged lowercase to match the
// list response: a url_fixed preset's params, secrets already masked as
// "••••" by the server.
type Channel struct {
	ID          string            `json:"ID"`
	Name        string            `json:"Name"`
	Kind        string            `json:"Kind"`
	CreatedAt   time.Time         `json:"CreatedAt"`
	DisabledAt  *time.Time        `json:"DisabledAt"`
	Destination string            `json:"Destination"`
	Params      map[string]string `json:"params,omitempty"`
}

// ChannelReq is the POST /api/v1/channels body apply sends: kind "email" with
// ToAddress, or kind "webhook" with a Preset (any id the server's
// notifiers.Presets() registry lists — slack, discord, teams, telegram,
// custom, …) and either URL (a pasted-URL preset) or Params (a url_fixed
// preset builds its own URL from these, e.g. telegram's token/chat_id). It
// holds secrets — the webhook URL and any secret param — so it is never
// printed.
type ChannelReq struct {
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	ToAddress string            `json:"to_address,omitempty"`
	Preset    string            `json:"preset,omitempty"`
	URL       string            `json:"url,omitempty"`
	Params    map[string]string `json:"params,omitempty"`
}

// ListChannels lists the org's channels, disabled ones excepted.
func (c *Client) ListChannels(ctx context.Context) ([]Channel, error) {
	var r struct {
		Channels []Channel `json:"channels"`
	}
	return r.Channels, c.do(ctx, http.MethodGet, "/api/v1/channels", nil, &r)
}

func (c *Client) CreateChannel(ctx context.Context, req ChannelReq) (*Channel, error) {
	var r struct {
		Channel Channel `json:"channel"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/channels", req, &r); err != nil {
		return nil, err
	}
	return &r.Channel, nil
}

// DeleteChannel deletes channel id (204; 404 if unknown). Policies that list
// it keep its id.
func (c *Client) DeleteChannel(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/channels/"+id, nil, nil)
}

// Policy mirrors internal/web/handlers.policyAPIJSON, stages included.
type Policy struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	IsDefault bool          `json:"is_default"`
	Stages    []PolicyStage `json:"stages"`
}

// PolicyStage is one escalation stage, both as listed and as sent: the
// server lists empty id lists as [], and a stage sent with nil lists stores
// none.
type PolicyStage struct {
	DelaySeconds  int            `json:"delay_seconds"`
	ChannelIDs    []string       `json:"channel_ids"`
	UserIDs       []string       `json:"user_ids"`
	OnCallTargets []OnCallTarget `json:"on_call_targets"`
	MinSeverity   string         `json:"min_severity,omitempty"`
}

// OnCallTarget notifies whoever is on call in a rotation: Offset 0 is the
// primary, 1 the next person, and so on.
type OnCallTarget struct {
	RotationID string `json:"rotation_id"`
	Offset     int    `json:"offset"`
}

// PolicyReq is the POST and PUT /api/v1/policies body. A PUT replaces the
// name and every stage, and keeps the policy's default flag.
type PolicyReq struct {
	Name   string        `json:"name"`
	Stages []PolicyStage `json:"stages"`
}

func (c *Client) ListPolicies(ctx context.Context) ([]Policy, error) {
	var r struct {
		Policies []Policy `json:"policies"`
	}
	return r.Policies, c.do(ctx, http.MethodGet, "/api/v1/policies", nil, &r)
}

func (c *Client) CreatePolicy(ctx context.Context, req PolicyReq) (*Policy, error) {
	var r struct {
		Policy Policy `json:"policy"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/policies", req, &r); err != nil {
		return nil, err
	}
	return &r.Policy, nil
}

// UpdatePolicy replaces policy id's name and stages. The server answers 400
// when a stage names a channel, user or rotation it does not list.
func (c *Client) UpdatePolicy(ctx context.Context, id string, req PolicyReq) (*Policy, error) {
	var r struct {
		Policy Policy `json:"policy"`
	}
	if err := c.do(ctx, http.MethodPut, "/api/v1/policies/"+id, req, &r); err != nil {
		return nil, err
	}
	return &r.Policy, nil
}

// Rotation mirrors internal/web/handlers.rotationAPIJSON.
type Rotation struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Cadence  string   `json:"cadence"`
	Timezone string   `json:"timezone"`
	UserIDs  []string `json:"user_ids"`
}

func (c *Client) ListRotations(ctx context.Context) ([]Rotation, error) {
	var r struct {
		Rotations []Rotation `json:"rotations"`
	}
	return r.Rotations, c.do(ctx, http.MethodGet, "/api/v1/rotations", nil, &r)
}
