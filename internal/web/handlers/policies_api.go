// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// PoliciesAPI serves JSON endpoints for escalation policies.
type PoliciesAPI struct {
	meta PoliciesMetaStore
}

func NewPoliciesAPI(meta PoliciesMetaStore) *PoliciesAPI {
	return &PoliciesAPI{meta: meta}
}

// policyAPIJSON is the JSON shape for an escalation policy.
type policyAPIJSON struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	IsDefault  bool           `json:"is_default"`
	StageCount int            `json:"stage_count"`
	Stages     []stageAPIJSON `json:"stages"`
}

// onCallTargetJSON is the JSON shape for one stage-level on-call rotation
// target, both in responses and in the POST/PUT request body.
type onCallTargetJSON struct {
	RotationID string `json:"rotation_id"`
	Offset     int    `json:"offset"`
}

// stageAPIJSON is the JSON shape for a single escalation stage.
type stageAPIJSON struct {
	DelaySeconds  int                `json:"delay_seconds"`
	ChannelIDs    []string           `json:"channel_ids"`
	UserIDs       []string           `json:"user_ids"`
	OnCallTargets []onCallTargetJSON `json:"on_call_targets"`
	MinSeverity   string             `json:"min_severity,omitempty"`
}

func policyToAPIJSON(p domain.EscalationPolicy) policyAPIJSON {
	stages := make([]stageAPIJSON, len(p.Stages))
	for i, st := range p.Stages {
		cids := make([]string, len(st.ChannelIDs))
		for j, c := range st.ChannelIDs {
			cids[j] = string(c)
		}
		uids := make([]string, len(st.UserIDs))
		for j, u := range st.UserIDs {
			uids[j] = string(u)
		}
		ocs := make([]onCallTargetJSON, len(st.OnCallTargets))
		for j, t := range st.OnCallTargets {
			ocs[j] = onCallTargetJSON{RotationID: string(t.RotationID), Offset: t.Offset}
		}
		stages[i] = stageAPIJSON{
			DelaySeconds:  st.DelaySeconds,
			ChannelIDs:    cids,
			UserIDs:       uids,
			OnCallTargets: ocs,
			MinSeverity:   string(st.MinSeverity),
		}
	}
	return policyAPIJSON{
		ID:         string(p.ID),
		Name:       p.Name,
		IsDefault:  p.IsDefault,
		StageCount: len(p.Stages),
		Stages:     stages,
	}
}

// List handles GET /api/v1/policies.
func (a *PoliciesAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}

	policies, err := a.meta.ListEscalationPolicies(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	out := make([]policyAPIJSON, len(policies))
	for i, p := range policies {
		out[i] = policyToAPIJSON(p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": out})
}

// Get handles GET /api/v1/policies/{id}.
func (a *PoliciesAPI) Get(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}

	id := domain.EscalationPolicyID(r.PathValue("id"))
	p, err := a.meta.GetEscalationPolicy(r.Context(), orgID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"policy": policyToAPIJSON(*p)})
}

// policyStageRequest is the request-body shape for one stage in
// POST/PUT /api/v1/policies.
type policyStageRequest struct {
	DelaySeconds  int                `json:"delay_seconds"`
	ChannelIDs    []string           `json:"channel_ids"`
	UserIDs       []string           `json:"user_ids"`
	OnCallTargets []onCallTargetJSON `json:"on_call_targets"`
	MinSeverity   string             `json:"min_severity"`
}

// policyRequest is the POST/PUT /api/v1/policies request body.
type policyRequest struct {
	Name   string               `json:"name"`
	Stages []policyStageRequest `json:"stages"`
}

// delayOnlyStages builds just enough of []domain.EscalationStage for
// validatePolicy to check name/stage-count/delay bounds before the request's
// channel/rotation/user ids are resolved against the store.
func delayOnlyStages(reqStages []policyStageRequest) []domain.EscalationStage {
	out := make([]domain.EscalationStage, len(reqStages))
	for i, rs := range reqStages {
		out[i] = domain.EscalationStage{DelaySeconds: rs.DelaySeconds}
	}
	return out
}

// stagesFromRequest converts the wire stages into domain.EscalationStage,
// validating that every channel/rotation/user id referenced belongs to this
// org (a cross-org id counts as unknown) and that on_call_targets offsets
// are non-negative and min_severity is empty or a known severity constant.
// Returns the HTTP status to use on error: 400 for a bad request, 500 if a
// lookup store call itself failed. Callers run validatePolicy first (see
// Create/Update) so the cheap, DB-free checks fail before these lookups.
func (a *PoliciesAPI) stagesFromRequest(ctx context.Context, orgID domain.OrgID, reqStages []policyStageRequest) ([]domain.EscalationStage, int, error) {
	channels, err := a.meta.ListNotificationChannels(ctx, orgID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	knownChannels := make(map[domain.NotificationChannelID]bool, len(channels))
	for _, c := range channels {
		knownChannels[c.ID] = true
	}

	rotations, err := a.meta.ListRotations(ctx, orgID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	knownRotations := make(map[domain.RotationID]bool, len(rotations))
	for _, rot := range rotations {
		knownRotations[rot.ID] = true
	}

	memberships, err := a.meta.ListMembershipsForOrg(ctx, orgID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	knownUsers := make(map[domain.UserID]bool, len(memberships))
	for _, m := range memberships {
		knownUsers[m.UserID] = true
	}

	stages := make([]domain.EscalationStage, len(reqStages))
	for i, rs := range reqStages {
		var cids []domain.NotificationChannelID
		for _, id := range rs.ChannelIDs {
			cid := domain.NotificationChannelID(id)
			if !knownChannels[cid] {
				return nil, http.StatusBadRequest, fmt.Errorf("unknown channel id: %s", id)
			}
			cids = append(cids, cid)
		}

		var uids []domain.UserID
		for _, id := range rs.UserIDs {
			uid := domain.UserID(id)
			if !knownUsers[uid] {
				return nil, http.StatusBadRequest, fmt.Errorf("unknown user id: %s", id)
			}
			uids = append(uids, uid)
		}

		var ocs []domain.OnCallTarget
		for _, t := range rs.OnCallTargets {
			if t.Offset < 0 {
				return nil, http.StatusBadRequest, fmt.Errorf("stage %d: on_call_targets offset must be >= 0", i+1)
			}
			rid := domain.RotationID(t.RotationID)
			if !knownRotations[rid] {
				return nil, http.StatusBadRequest, fmt.Errorf("unknown rotation id: %s", t.RotationID)
			}
			ocs = append(ocs, domain.OnCallTarget{RotationID: rid, Offset: t.Offset})
		}

		minSev := domain.AlertSeverity(strings.TrimSpace(rs.MinSeverity))
		switch minSev {
		case "", domain.SeverityInfo, domain.SeverityWarning, domain.SeverityError, domain.SeverityCritical:
			// ok
		default:
			return nil, http.StatusBadRequest, fmt.Errorf("unknown min_severity")
		}

		stages[i] = domain.EscalationStage{
			DelaySeconds:  rs.DelaySeconds,
			ChannelIDs:    cids,
			UserIDs:       uids,
			OnCallTargets: ocs,
			MinSeverity:   minSev,
		}
	}
	return stages, 0, nil
}

// Create handles POST /api/v1/policies.
func (a *PoliciesAPI) Create(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}

	var req policyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if err := validatePolicy(req.Name, delayOnlyStages(req.Stages)); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	stages, status, err := a.stagesFromRequest(r.Context(), orgID, req.Stages)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	p := &domain.EscalationPolicy{
		ID:        domain.EscalationPolicyID("pol_" + randID(12)),
		OrgID:     orgID,
		Name:      req.Name,
		IsDefault: false,
		Stages:    stages,
		CreatedAt: time.Now().UTC(),
	}
	if err := a.meta.UpsertEscalationPolicy(r.Context(), p); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"policy": policyToAPIJSON(*p)})
}

// Update handles PUT /api/v1/policies/{id}. IsDefault and CreatedAt cannot
// change through this endpoint; name and stages are replaced wholesale.
func (a *PoliciesAPI) Update(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}

	id := domain.EscalationPolicyID(r.PathValue("id"))
	existing, err := a.meta.GetEscalationPolicy(r.Context(), orgID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	var req policyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if err := validatePolicy(req.Name, delayOnlyStages(req.Stages)); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	stages, status, err := a.stagesFromRequest(r.Context(), orgID, req.Stages)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	p := &domain.EscalationPolicy{
		ID:        id,
		OrgID:     orgID,
		Name:      req.Name,
		IsDefault: existing.IsDefault,
		Stages:    stages,
		CreatedAt: existing.CreatedAt,
	}
	if err := a.meta.UpsertEscalationPolicy(r.Context(), p); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": policyToAPIJSON(*p)})
}
