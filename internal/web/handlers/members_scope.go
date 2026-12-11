// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// ScopeMetaStore is the narrow MetaStore subset the per-project scope control
// needs: the scope itself, plus enough of the paging graph to refuse a scope
// that would leave someone on call for a project they can no longer open.
type ScopeMetaStore interface {
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
	GetMemberProjectScope(ctx context.Context, orgID domain.OrgID, userID domain.UserID) ([]domain.ProjectID, error)
	SetMemberProjectScope(ctx context.Context, orgID domain.OrgID, userID domain.UserID, projectIDs []domain.ProjectID) error
	GetEscalationPolicy(ctx context.Context, orgID domain.OrgID, id domain.EscalationPolicyID) (*domain.EscalationPolicy, error)
	GetDefaultEscalationPolicy(ctx context.Context, orgID domain.OrgID) (*domain.EscalationPolicy, error)
	ListRotations(ctx context.Context, orgID domain.OrgID) ([]domain.Rotation, error)
}

// ScopeHandler processes POST /members/{user_id}/scope.
type ScopeHandler struct {
	meta ScopeMetaStore
}

func NewScopeHandler(meta ScopeMetaStore) *ScopeHandler {
	return &ScopeHandler{meta: meta}
}

// Set replaces a member's project scope. Submitting no project checkboxes
// clears the scope and restores full org access.
func (h *ScopeHandler) Set(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	target := domain.UserID(r.PathValue("user_id"))
	if target == "" {
		http.Error(w, "missing user_id", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var wanted []domain.ProjectID
	for _, raw := range r.Form["project_id"] {
		if raw = strings.TrimSpace(raw); raw != "" {
			wanted = append(wanted, domain.ProjectID(raw))
		}
	}

	// Decision, taken with the spec: a scoped member must be able to open the
	// project they get paged for. Refuse the scope rather than silently
	// pulling them off the roster — the alternative is someone discovering at
	// 3am that a page they expected never came.
	if len(wanted) > 0 {
		conflicts, err := h.onCallConflicts(r.Context(), orgID, target, wanted)
		if err != nil {
			http.Error(w, "check on-call: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if len(conflicts) > 0 {
			http.Error(w, fmt.Sprintf(
				"cannot scope this member: they are on call for %s, which the new scope excludes. Remove them from that escalation path first, or include the project.",
				strings.Join(conflicts, ", ")), http.StatusConflict)
			return
		}
	}

	if err := h.meta.SetMemberProjectScope(r.Context(), orgID, target, wanted); err != nil {
		http.Error(w, "set scope: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/members?scoped=1", http.StatusSeeOther)
}

// onCallConflicts returns the names of projects that page this user but are
// absent from the proposed scope.
//
// The walk is project → escalation policy → stage → (user directly | rotation
// roster). Rotations carry no project of their own, so the project link can
// only be established from this direction.
func (h *ScopeHandler) onCallConflicts(ctx context.Context, orgID domain.OrgID, userID domain.UserID, wanted []domain.ProjectID) ([]string, error) {
	allowed := make(map[domain.ProjectID]bool, len(wanted))
	for _, id := range wanted {
		allowed[id] = true
	}

	projects, err := h.meta.ListProjects(ctx, orgID)
	if err != nil {
		return nil, err
	}
	rotations, err := h.meta.ListRotations(ctx, orgID)
	if err != nil {
		return nil, err
	}
	rosterHasUser := make(map[domain.RotationID]bool, len(rotations))
	for _, rot := range rotations {
		for _, u := range rot.UserIDs {
			if u == userID {
				rosterHasUser[rot.ID] = true
				break
			}
		}
	}

	var defaultPolicy *domain.EscalationPolicy
	var conflicts []string
	for _, p := range projects {
		if allowed[p.ID] {
			continue
		}
		policy := (*domain.EscalationPolicy)(nil)
		if p.PolicyID != nil {
			policy, _ = h.meta.GetEscalationPolicy(ctx, orgID, *p.PolicyID)
		}
		if policy == nil {
			if defaultPolicy == nil {
				defaultPolicy, _ = h.meta.GetDefaultEscalationPolicy(ctx, orgID)
			}
			policy = defaultPolicy
		}
		if policy == nil {
			continue
		}
		if policyPages(policy, userID, rosterHasUser) {
			conflicts = append(conflicts, p.Name)
		}
	}
	return conflicts, nil
}

// policyPages reports whether any stage of the policy reaches the user, either
// by naming them directly or through a rotation whose roster they are on.
func policyPages(policy *domain.EscalationPolicy, userID domain.UserID, rosterHasUser map[domain.RotationID]bool) bool {
	for _, st := range policy.Stages {
		for _, u := range st.UserIDs {
			if u == userID {
				return true
			}
		}
		for _, t := range st.OnCallTargets {
			if rosterHasUser[t.RotationID] {
				return true
			}
		}
	}
	return false
}
