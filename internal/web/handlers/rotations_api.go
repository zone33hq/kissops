// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// RotationsAPIStore is the narrow store the rotations JSON API needs.
type RotationsAPIStore interface {
	ListRotations(ctx context.Context, orgID domain.OrgID) ([]domain.Rotation, error)
}

// RotationsAPI serves the read-only JSON listing of on-call rotations —
// enough for `kissops-cli apply` to resolve `oncall: <rotation name>` targets
// when building a managed escalation policy.
type RotationsAPI struct{ meta RotationsAPIStore }

func NewRotationsAPI(meta RotationsAPIStore) *RotationsAPI { return &RotationsAPI{meta: meta} }

// rotationAPIJSON is the JSON shape for one rotation.
type rotationAPIJSON struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Cadence  string   `json:"cadence"`
	Timezone string   `json:"timezone"`
	UserIDs  []string `json:"user_ids"`
}

func rotationToAPIJSON(r domain.Rotation) rotationAPIJSON {
	uids := make([]string, len(r.UserIDs))
	for i, u := range r.UserIDs {
		uids[i] = string(u)
	}
	return rotationAPIJSON{
		ID:       string(r.ID),
		Name:     r.Name,
		Cadence:  r.Cadence,
		Timezone: r.Timezone,
		UserIDs:  uids,
	}
}

// List handles GET /api/v1/rotations.
func (a *RotationsAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}

	rotations, err := a.meta.ListRotations(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	out := make([]rotationAPIJSON, len(rotations))
	for i, rot := range rotations {
		out[i] = rotationToAPIJSON(rot)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rotations": out})
}
