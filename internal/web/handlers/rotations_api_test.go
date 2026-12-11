// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// fakeRotationsStore is a minimal RotationsAPIStore.
type fakeRotationsStore struct {
	rotations []domain.Rotation
}

func (f *fakeRotationsStore) ListRotations(_ context.Context, orgID domain.OrgID) ([]domain.Rotation, error) {
	var out []domain.Rotation
	for _, r := range f.rotations {
		if r.OrgID == orgID {
			out = append(out, r)
		}
	}
	return out, nil
}

func TestRotationsAPI_List(t *testing.T) {
	store := &fakeRotationsStore{rotations: []domain.Rotation{
		{
			ID: "rot_1", OrgID: "org_1", Name: "primary", Cadence: domain.RotationCadenceWeekly,
			Timezone: "Europe/Paris", UserIDs: []domain.UserID{"u_alice", "u_bob"}, CreatedAt: time.Now(),
		},
		{
			ID: "rot_2", OrgID: "org_1", Name: "secondary", Cadence: domain.RotationCadenceDaily,
			Timezone: "UTC", CreatedAt: time.Now(), // no roster
		},
		// Different org — must not appear.
		{ID: "rot_other_org", OrgID: "org_2", Name: "other-org", Cadence: domain.RotationCadenceWeekly, CreatedAt: time.Now()},
	}}

	api := NewRotationsAPI(store)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rotations", nil).WithContext(policiesTestCtx())
	rec := httptest.NewRecorder()
	api.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Rotations []rotationAPIJSON `json:"rotations"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Rotations) != 2 {
		t.Fatalf("want 2 rotations (tenant-isolated), got %d: %+v", len(resp.Rotations), resp.Rotations)
	}

	byID := map[string]rotationAPIJSON{}
	for _, r := range resp.Rotations {
		byID[r.ID] = r
	}

	primary, ok := byID["rot_1"]
	if !ok {
		t.Fatal("rot_1 not in response")
	}
	if primary.Name != "primary" {
		t.Errorf("name: want primary, got %q", primary.Name)
	}
	if primary.Cadence != domain.RotationCadenceWeekly {
		t.Errorf("cadence: want weekly, got %q", primary.Cadence)
	}
	if primary.Timezone != "Europe/Paris" {
		t.Errorf("timezone: want Europe/Paris, got %q", primary.Timezone)
	}
	if len(primary.UserIDs) != 2 || primary.UserIDs[0] != "u_alice" || primary.UserIDs[1] != "u_bob" {
		t.Errorf("user_ids: got %v", primary.UserIDs)
	}

	secondary, ok := byID["rot_2"]
	if !ok {
		t.Fatal("rot_2 not in response")
	}
	if len(secondary.UserIDs) != 0 {
		t.Errorf("empty roster: want [], got %v", secondary.UserIDs)
	}

	if _, ok := byID["rot_other_org"]; ok {
		t.Error("other org rotation should not appear")
	}

	// An empty roster serialises [] rather than null.
	if strings.Contains(rec.Body.String(), `"user_ids":null`) {
		t.Errorf("user_ids serialised as null, want []: %s", rec.Body.String())
	}
}
