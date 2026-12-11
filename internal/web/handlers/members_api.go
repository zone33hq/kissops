// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

// MembersAPI serves JSON endpoints for member management.
type MembersAPI struct {
	meta    MembersMetaStore
	smtp    *notify.SMTP
	baseURL string
}

func NewMembersAPI(meta MembersMetaStore, smtp *notify.SMTP, baseURL string) *MembersAPI {
	return &MembersAPI{meta: meta, smtp: smtp, baseURL: strings.TrimRight(baseURL, "/")}
}

// memberJSON is the JSON shape for an active member.
type memberJSON struct {
	UserID   string `json:"user_id"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	JoinedAt string `json:"joined_at"`
	Source   string `json:"source"`
}

// pendingInviteJSON is the JSON shape for a pending invitation.
type pendingInviteJSON struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	ExpiresAt string `json:"expires_at"`
	CreatedAt string `json:"created_at"`
	InvitedBy string `json:"invited_by"`
}

// List handles GET /api/v1/members.
func (a *MembersAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}

	memberships, err := a.meta.ListMembershipsForOrg(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	members := make([]memberJSON, 0, len(memberships))
	for _, m := range memberships {
		u, err := a.meta.GetUserByID(r.Context(), m.UserID)
		if err != nil {
			continue // skip deleted users
		}
		members = append(members, memberJSON{
			UserID:   string(m.UserID),
			Email:    u.Email,
			Role:     m.Role,
			JoinedAt: m.JoinedAt.UTC().Format(time.RFC3339),
			Source:   m.Source,
		})
	}

	pending, _ := a.meta.ListPendingInvitations(r.Context(), orgID)
	pendingOut := make([]pendingInviteJSON, 0, len(pending))
	for _, inv := range pending {
		inviterEmail := string(inv.InvitedBy) // fallback to ID
		if u, err := a.meta.GetUserByID(r.Context(), inv.InvitedBy); err == nil {
			inviterEmail = u.Email
		}
		pendingOut = append(pendingOut, pendingInviteJSON{
			ID:        string(inv.ID),
			Email:     inv.Email,
			Role:      inv.Role,
			ExpiresAt: inv.ExpiresAt.UTC().Format(time.RFC3339),
			CreatedAt: inv.CreatedAt.UTC().Format(time.RFC3339),
			InvitedBy: inviterEmail,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"members": members,
		"pending": pendingOut,
	})
}

// inviteRequest is the JSON body for POST /api/v1/members/invite.
type inviteAPIRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
}

// Invite handles POST /api/v1/members/invite.
func (a *MembersAPI) Invite(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	currentUserID, _ := auth.UserFromContext(r.Context())

	var req inviteAPIRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	rawEmail := strings.TrimSpace(strings.ToLower(req.Email))
	addr, err := mail.ParseAddress(rawEmail)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid email address")
		return
	}
	normalizedEmail := strings.ToLower(strings.TrimSpace(addr.Address))

	role := req.Role
	if role == "owner" {
		writeJSONError(w, http.StatusBadRequest, "role 'owner' cannot be assigned via invitation")
		return
	}
	switch role {
	case "admin", "responder", "viewer":
		// valid
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid role %q: must be admin, responder, or viewer", role))
		return
	}

	// Idempotency: revoke any existing pending invitation for this email.
	existing, _ := a.meta.ListPendingInvitations(r.Context(), orgID)
	for _, inv := range existing {
		if strings.EqualFold(inv.Email, normalizedEmail) {
			_ = a.meta.RevokeInvitation(r.Context(), orgID, inv.ID, time.Now().UTC())
		}
	}

	now := time.Now().UTC()
	token := randID(24) + randID(8) // ~32 bytes entropy, URL-safe base64
	inv := &domain.Invitation{
		ID:        domain.InvitationID("inv_" + randID(12)),
		OrgID:     orgID,
		Email:     normalizedEmail,
		Role:      role,
		Token:     token,
		InvitedBy: currentUserID,
		CreatedAt: now,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	if err := a.meta.CreateInvitation(r.Context(), inv); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create invitation: "+err.Error())
		return
	}

	// Fire-and-forget email.
	subject := "You're invited to KissOPS"
	body := fmt.Sprintf(
		"You've been invited to join the %s organization as a %s.\n\nAccept (valid 7 days):\n%s/invite/accept?token=%s\n\nIf you weren't expecting this, ignore this email.",
		string(orgID), role, a.baseURL, url.QueryEscape(token),
	)
	if err := a.smtp.Send(r.Context(), normalizedEmail, subject, body); err != nil {
		slog.Error("members api: invitation email not sent", "org", orgID, "invitation", inv.ID, "err", err)
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"invitation": pendingInviteJSON{
			ID:        string(inv.ID),
			Email:     inv.Email,
			Role:      inv.Role,
			ExpiresAt: inv.ExpiresAt.UTC().Format(time.RFC3339),
			CreatedAt: inv.CreatedAt.UTC().Format(time.RFC3339),
			InvitedBy: string(inv.InvitedBy),
		},
	})
}

// RevokeInvitation handles DELETE /api/v1/invitations/{id}.
func (a *MembersAPI) RevokeInvitation(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	invID := domain.InvitationID(r.PathValue("id"))
	// Existence + tenant probe: GetInvitation is org-scoped, so another org's
	// id is simply not found.
	if _, err := a.meta.GetInvitation(r.Context(), orgID, invID); err != nil {
		http.NotFound(w, r)
		return
	}
	_ = a.meta.RevokeInvitation(r.Context(), orgID, invID, time.Now().UTC())
	w.WriteHeader(http.StatusNoContent)
}
