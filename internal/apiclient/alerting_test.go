// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

// decodeBody decodes a request body into a generic map, so a test sees the
// exact keys the client sends — omitted ones included.
func decodeBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("decode %s %s body: %v", r.Method, r.URL.Path, err)
	}
	return body
}

// TestClient_Channels covers ListChannels (the redacted, capitalised listing),
// CreateChannel for an email and a webhook preset, and DeleteChannel.
func TestClient_Channels(t *testing.T) {
	var bodies []map[string]any
	var deleted string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/channels", func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); auth != "Bearer kops_tok" {
			t.Errorf("Authorization = %q, want Bearer kops_tok", auth)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"channels":[{"ID":"ch_1","Name":"kissops:shop:email:1a2b3c4d","Kind":"email",`+
			`"CreatedAt":"2026-09-01T12:00:00Z","DisabledAt":null,"Destination":"oncall@acme.io"}]}`)
	})
	mux.HandleFunc("POST /api/v1/channels", func(w http.ResponseWriter, r *http.Request) {
		body := decodeBody(t, r)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"channel":{"ID":"ch_%d","Name":%q,"Kind":%q,"CreatedAt":"2026-09-01T12:01:00Z","DisabledAt":null,"Destination":"redacted"}}`,
			len(bodies)+1, body["name"], body["kind"])
	})
	mux.HandleFunc("DELETE /api/v1/channels/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleted = r.PathValue("id")
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")
	ctx := context.Background()

	channels, err := c.ListChannels(ctx)
	if err != nil {
		t.Fatalf("ListChannels: %v", err)
	}
	want := []Channel{{
		ID: "ch_1", Name: "kissops:shop:email:1a2b3c4d", Kind: "email",
		CreatedAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC), Destination: "oncall@acme.io",
	}}
	if !reflect.DeepEqual(channels, want) {
		t.Errorf("channels = %+v\nwant %+v", channels, want)
	}

	email, err := c.CreateChannel(ctx, ChannelReq{Name: "kissops:shop:email:1a2b3c4d", Kind: "email", ToAddress: "oncall@acme.io"})
	if err != nil {
		t.Fatalf("CreateChannel(email): %v", err)
	}
	slack, err := c.CreateChannel(ctx, ChannelReq{Name: "kissops:shop:slack:9f8e7d6c", Kind: "webhook", Preset: "slack", URL: "https://hooks.slack.com/services/T0/B0/X"})
	if err != nil {
		t.Fatalf("CreateChannel(slack): %v", err)
	}
	if email.ID != "ch_2" || slack.ID != "ch_3" || slack.Name != "kissops:shop:slack:9f8e7d6c" || slack.Kind != "webhook" {
		t.Errorf("created channels = %+v, %+v", email, slack)
	}
	wantBodies := []map[string]any{
		{"name": "kissops:shop:email:1a2b3c4d", "kind": "email", "to_address": "oncall@acme.io"},
		{"name": "kissops:shop:slack:9f8e7d6c", "kind": "webhook", "preset": "slack", "url": "https://hooks.slack.com/services/T0/B0/X"},
	}
	if !reflect.DeepEqual(bodies, wantBodies) {
		t.Errorf("POST bodies = %v\nwant %v (the fields a kind does not use are omitted)", bodies, wantBodies)
	}

	if err := c.DeleteChannel(ctx, "ch_3"); err != nil {
		t.Fatalf("DeleteChannel: %v", err)
	}
	if deleted != "ch_3" {
		t.Errorf("deleted = %q, want ch_3", deleted)
	}
}

// TestClient_PolicyStagesAndWrites covers the stages ListPolicies decodes and
// the bodies CreatePolicy and UpdatePolicy send.
func TestClient_PolicyStagesAndWrites(t *testing.T) {
	const policyJSON = `{"id":%q,"name":"kissops:shop","is_default":false,"stage_count":1,"stages":[` +
		`{"delay_seconds":0,"channel_ids":["ch_1"],"user_ids":[],"on_call_targets":[{"rotation_id":"rot_1","offset":0}]}]}`
	var bodies []map[string]any
	var putID string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"policies":[`+policyJSON+`,{"id":"pol_ui","name":"Backend","is_default":true,"stage_count":2,"stages":[`+
			`{"delay_seconds":0,"channel_ids":[],"user_ids":["u_1"],"on_call_targets":[]},`+
			`{"delay_seconds":300,"channel_ids":["ch_9"],"user_ids":[],"on_call_targets":[{"rotation_id":"rot_2","offset":1}],"min_severity":"critical"}]}]}`, "pol_1")
	})
	mux.HandleFunc("POST /api/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		bodies = append(bodies, decodeBody(t, r))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"policy":`+policyJSON+`}`, "pol_2")
	})
	mux.HandleFunc("PUT /api/v1/policies/{id}", func(w http.ResponseWriter, r *http.Request) {
		putID = r.PathValue("id")
		bodies = append(bodies, decodeBody(t, r))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"policy":`+policyJSON+`}`, putID)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")
	ctx := context.Background()

	policies, err := c.ListPolicies(ctx)
	if err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	managedStage := PolicyStage{ChannelIDs: []string{"ch_1"}, UserIDs: []string{}, OnCallTargets: []OnCallTarget{{RotationID: "rot_1"}}}
	want := []Policy{
		{ID: "pol_1", Name: "kissops:shop", Stages: []PolicyStage{managedStage}},
		{ID: "pol_ui", Name: "Backend", IsDefault: true, Stages: []PolicyStage{
			{ChannelIDs: []string{}, UserIDs: []string{"u_1"}, OnCallTargets: []OnCallTarget{}},
			{DelaySeconds: 300, ChannelIDs: []string{"ch_9"}, UserIDs: []string{}, OnCallTargets: []OnCallTarget{{RotationID: "rot_2", Offset: 1}}, MinSeverity: "critical"},
		}},
	}
	if !reflect.DeepEqual(policies, want) {
		t.Errorf("policies = %+v\nwant %+v", policies, want)
	}

	req := PolicyReq{Name: "kissops:shop", Stages: []PolicyStage{managedStage}}
	created, err := c.CreatePolicy(ctx, req)
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	if created.ID != "pol_2" || !reflect.DeepEqual(created.Stages, []PolicyStage{managedStage}) {
		t.Errorf("created = %+v", created)
	}
	updated, err := c.UpdatePolicy(ctx, "pol_1", req)
	if err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	if putID != "pol_1" || updated.ID != "pol_1" {
		t.Errorf("PUT id = %q, updated = %+v; want pol_1", putID, updated)
	}
	wantBody := map[string]any{"name": "kissops:shop", "stages": []any{map[string]any{
		"delay_seconds":   float64(0),
		"channel_ids":     []any{"ch_1"},
		"user_ids":        []any{},
		"on_call_targets": []any{map[string]any{"rotation_id": "rot_1", "offset": float64(0)}},
	}}}
	if !reflect.DeepEqual(bodies, []map[string]any{wantBody, wantBody}) {
		t.Errorf("POST and PUT bodies = %v\nwant %v twice (min_severity omitted when empty)", bodies, wantBody)
	}
}

func TestClient_ListRotations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/rotations" {
			t.Errorf("request = %s %s, want GET /api/v1/rotations", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"rotations":[{"id":"rot_1","name":"Backend Team","cadence":"weekly","timezone":"Europe/Paris","user_ids":["u_1","u_2"]}]}`)
	}))
	t.Cleanup(srv.Close)

	rotations, err := New(srv.URL, "kops_tok").ListRotations(context.Background())
	if err != nil {
		t.Fatalf("ListRotations: %v", err)
	}
	want := []Rotation{{ID: "rot_1", Name: "Backend Team", Cadence: "weekly", Timezone: "Europe/Paris", UserIDs: []string{"u_1", "u_2"}}}
	if !reflect.DeepEqual(rotations, want) {
		t.Errorf("rotations = %+v\nwant %+v", rotations, want)
	}
}
