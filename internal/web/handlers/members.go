// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

// MembersMetaStore is the narrow MetaStore subset the members handler needs.
type MembersMetaStore interface {
	GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error)
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
	RemoveMembership(ctx context.Context, orgID domain.OrgID, userID domain.UserID) error
	CreateInvitation(ctx context.Context, i *domain.Invitation) error
	GetInvitation(ctx context.Context, orgID domain.OrgID, id domain.InvitationID) (*domain.Invitation, error)
	ListPendingInvitations(ctx context.Context, orgID domain.OrgID) ([]domain.Invitation, error)
	RevokeInvitation(ctx context.Context, orgID domain.OrgID, id domain.InvitationID, at time.Time) error
	// RemoveUserFromAllRotations strips the user from every rotation roster
	// in the org. Called right after RemoveMembership to avoid ghost roster
	// entries that the escalator could no longer page.
	RemoveUserFromAllRotations(ctx context.Context, orgID domain.OrgID, userID domain.UserID) ([]domain.RotationID, error)
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
	GetMemberProjectScope(ctx context.Context, orgID domain.OrgID, userID domain.UserID) ([]domain.ProjectID, error)
	// ListAgentKeys names, on the remove confirmation, the agent keys that
	// removing a member revokes.
	ListAgentKeys(ctx context.Context, orgID domain.OrgID, createdBy domain.UserID) ([]domain.AgentKey, error)
}

// MembersHandler renders /members and processes invite/remove/revoke/resend POSTs.
type MembersHandler struct {
	meta    MembersMetaStore
	smtp    *notify.SMTP
	tmpl    map[string]*template.Template
	baseURL string
}

func NewMembersHandler(meta MembersMetaStore, smtp *notify.SMTP, tmpl map[string]*template.Template, baseURL string) *MembersHandler {
	return &MembersHandler{meta: meta, smtp: smtp, tmpl: tmpl, baseURL: strings.TrimRight(baseURL, "/")}
}

// memberRow is a view-model row for an active member.
type memberRow struct {
	UserID   domain.UserID
	Email    string
	Role     string
	JoinedAt time.Time
	IsYou    bool
	// Scope is the set of projects this member is limited to. Empty means
	// every project in the org.
	Scope map[domain.ProjectID]bool
	// Scopable is false for owners and admins, who run the org and are never
	// restricted to a subset of projects.
	Scopable bool
	// RemoveConfirm is the remove button's confirmation, naming the agent
	// keys removal revokes.
	RemoveConfirm string
}

// pendingRow is a view-model row for a pending invitation.
type pendingRow struct {
	ID        domain.InvitationID
	Email     string
	Role      string
	InvitedBy string
	ExpiresIn string
	ExpiresAt time.Time
}

// humanizeDuration returns a short human-readable relative duration.
// Exported so embed.go can register it as a template func.
func humanizeDuration(d time.Duration) string {
	if d <= 0 {
		return "expired"
	}
	hours := int(d.Hours())
	days := hours / 24
	switch {
	case days >= 2:
		return fmt.Sprintf("%d days", days)
	case days == 1:
		return "1 day"
	case hours >= 2:
		return fmt.Sprintf("%d hours", hours)
	case hours == 1:
		return "1 hour"
	default:
		mins := int(d.Minutes())
		if mins < 1 {
			return "< 1 minute"
		}
		return fmt.Sprintf("%d minutes", mins)
	}
}

// List handles GET /members.
func (h *MembersHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	currentUserID, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	memberships, err := h.meta.ListMembershipsForOrg(r.Context(), orgID)
	if err != nil {
		http.Error(w, "list members: "+err.Error(), http.StatusInternalServerError)
		return
	}

	canManage := domain.CanManageOrg(memberships, orgID, currentUserID)
	projects, _ := h.meta.ListProjects(r.Context(), orgID)

	// Removing a member revokes the agent keys they created (D8); only an
	// owner or admin sees the remove button, so only they need the names.
	agentKeys := map[domain.UserID][]string{}
	agentKeysErr := false
	if canManage {
		keys, err := h.meta.ListAgentKeys(r.Context(), orgID, "")
		if err != nil {
			slog.Warn("members: agent key list failed, remove-confirmation omits key names", "org", orgID, "err", err)
			agentKeysErr = true
		}
		now := time.Now().UTC()
		for _, k := range keys {
			if k.Status(now) == domain.AgentKeyActive {
				agentKeys[k.CreatedBy] = append(agentKeys[k.CreatedBy], k.Name)
			}
		}
	}

	// Build member rows with user emails (N+1 is fine; small list).
	var members []memberRow
	for _, m := range memberships {
		u, err := h.meta.GetUserByID(r.Context(), m.UserID)
		if err != nil {
			continue // skip deleted users
		}
		scope, _ := h.meta.GetMemberProjectScope(r.Context(), orgID, m.UserID)
		scopeSet := make(map[domain.ProjectID]bool, len(scope))
		for _, pid := range scope {
			scopeSet[pid] = true
		}
		members = append(members, memberRow{
			UserID:        m.UserID,
			Email:         u.Email,
			Role:          m.Role,
			JoinedAt:      m.JoinedAt,
			IsYou:         m.UserID == currentUserID,
			Scope:         scopeSet,
			Scopable:      !domain.IsOrgManager(m.Role),
			RemoveConfirm: removeConfirm(u.Email, agentKeys[m.UserID], agentKeysErr),
		})
	}

	// Pending invitations.
	pending, _ := h.meta.ListPendingInvitations(r.Context(), orgID)
	now := time.Now().UTC()
	var pendingRows []pendingRow
	for _, inv := range pending {
		inviterEmail := string(inv.InvitedBy) // fallback to ID
		if u, err := h.meta.GetUserByID(r.Context(), inv.InvitedBy); err == nil {
			inviterEmail = u.Email
		}
		pendingRows = append(pendingRows, pendingRow{
			ID:        inv.ID,
			Email:     inv.Email,
			Role:      inv.Role,
			InvitedBy: inviterEmail,
			ExpiresIn: humanizeDuration(inv.ExpiresAt.Sub(now)),
			ExpiresAt: inv.ExpiresAt,
		})
	}

	flashInvited := r.URL.Query().Get("invited")
	flashResent := r.URL.Query().Get("resent")

	h.render(w, r, "members_list", map[string]any{
		"User":         currentUserID,
		"UserEmail":    email,
		"OrgID":        orgID,
		"Members":      members,
		"AllProjects":  projects,
		"Pending":      pendingRows,
		"CanManage":    canManage,
		"FlashInvited": flashInvited,
		"FlashResent":  flashResent,
	})
}

// removeConfirm is the remove button's confirmation. Removing a member revokes
// the agent keys they created, so it names them: an admin can re-create a CI
// key under their own name before confirming. keysErr is true when the agent
// keys could not be listed at all: keys may still exist and are still
// revoked, so the confirmation says so instead of silently implying there
// are none.
func removeConfirm(email string, keys []string, keysErr bool) string {
	msg := "Remove " + email + "?"
	switch {
	case keysErr:
		msg += " Could not list this member's agent keys; they will still be revoked."
	case len(keys) == 1:
		msg += " This revokes 1 agent key: " + keys[0] + "."
	case len(keys) > 1:
		msg += " This revokes " + strconv.Itoa(len(keys)) + " agent keys: " + strings.Join(keys, ", ") + "."
	default:
		return msg
	}
	return msg + " Re-create any key still needed under your own name first."
}

// Invite handles POST /members/invite.
func (h *MembersHandler) Invite(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	currentUserID, _ := auth.UserFromContext(r.Context())

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	rawEmail := strings.TrimSpace(strings.ToLower(r.FormValue("email")))
	addr, err := mail.ParseAddress(rawEmail)
	if err != nil {
		http.Redirect(w, r, "/members?error=bad_email", http.StatusSeeOther)
		return
	}
	normalizedEmail := strings.ToLower(strings.TrimSpace(addr.Address))

	role := r.FormValue("role")
	if role == "owner" {
		http.Redirect(w, r, "/members?error=owner_not_allowed", http.StatusSeeOther)
		return
	}
	switch role {
	case "admin", "responder", "viewer":
		// valid
	default:
		role = "viewer"
	}

	// Idempotency: revoke any existing pending invitation for this email.
	existing, _ := h.meta.ListPendingInvitations(r.Context(), orgID)
	for _, inv := range existing {
		if strings.EqualFold(inv.Email, normalizedEmail) {
			_ = h.meta.RevokeInvitation(r.Context(), orgID, inv.ID, time.Now().UTC())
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
	if err := h.meta.CreateInvitation(r.Context(), inv); err != nil {
		http.Error(w, "create invitation: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Fire-and-forget email.
	subject := "You're invited to KissOPS"
	body := fmt.Sprintf(
		"You've been invited to join the %s organization as a %s.\n\nAccept (valid 7 days):\n%s/invite/accept?token=%s\n\nIf you weren't expecting this, ignore this email.",
		string(orgID), role, h.baseURL, url.QueryEscape(token),
	)
	if err := h.smtp.Send(r.Context(), normalizedEmail, subject, body); err != nil {
		slog.Error("members: invitation email not sent", "org", orgID, "invitation", inv.ID, "err", err)
	}

	http.Redirect(w, r, "/members?invited="+url.QueryEscape(normalizedEmail), http.StatusSeeOther)
}

// Remove handles POST /members/{user_id}/remove.
func (h *MembersHandler) Remove(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	currentUserID, _ := auth.UserFromContext(r.Context())

	memberships, err := h.meta.ListMembershipsForOrg(r.Context(), orgID)
	if err != nil {
		http.Error(w, "list members: "+err.Error(), http.StatusInternalServerError)
		return
	}

	targetID := domain.UserID(r.PathValue("user_id"))

	// Self-removal guard.
	if targetID == currentUserID {
		http.Error(w, "cannot remove yourself", http.StatusBadRequest)
		return
	}

	// Last-owner guard.
	var targetRole string
	ownerCount := 0
	for _, m := range memberships {
		if m.Role == "owner" {
			ownerCount++
		}
		if m.UserID == targetID {
			targetRole = m.Role
		}
	}
	if targetRole == "owner" && ownerCount <= 1 {
		http.Error(w, "cannot remove the last owner", http.StatusBadRequest)
		return
	}

	if err := h.meta.RemoveMembership(r.Context(), orgID, targetID); err != nil {
		http.Error(w, "remove membership: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Sweep the user from every rotation roster in the org. Logged at INFO so
	// the operator sees which rotations were affected; failures here don't
	// roll back the membership removal (the membership is the source of
	// truth — a stale roster entry just routes to a non-member).
	if affected, err := h.meta.RemoveUserFromAllRotations(r.Context(), orgID, targetID); err != nil {
		slog.Warn("members: rotation roster sweep failed", "org", orgID, "member", targetID, "err", err)
	} else if len(affected) > 0 {
		log.Printf("members: removed %s from %d rotation roster(s) in %s: %v", targetID, len(affected), orgID, affected)
	}
	http.Redirect(w, r, "/members", http.StatusSeeOther)
}

// RevokeInvitation handles POST /invitations/{id}/revoke.
func (h *MembersHandler) RevokeInvitation(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	invID := domain.InvitationID(r.PathValue("id"))
	// Existence + tenant probe: GetInvitation is org-scoped, so another org's
	// id is simply not found.
	if _, err := h.meta.GetInvitation(r.Context(), orgID, invID); err != nil {
		http.NotFound(w, r)
		return
	}
	_ = h.meta.RevokeInvitation(r.Context(), orgID, invID, time.Now().UTC())
	http.Redirect(w, r, "/members", http.StatusSeeOther)
}

// ResendInvitation handles POST /invitations/{id}/resend.
func (h *MembersHandler) ResendInvitation(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	currentUserID, _ := auth.UserFromContext(r.Context())

	invID := domain.InvitationID(r.PathValue("id"))
	old, err := h.meta.GetInvitation(r.Context(), orgID, invID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	now := time.Now().UTC()
	// Revoke old.
	_ = h.meta.RevokeInvitation(r.Context(), orgID, invID, now)

	// Create fresh invitation.
	token := randID(24) + randID(8)
	newInv := &domain.Invitation{
		ID:        domain.InvitationID("inv_" + randID(12)),
		OrgID:     orgID,
		Email:     old.Email,
		Role:      old.Role,
		Token:     token,
		InvitedBy: currentUserID,
		CreatedAt: now,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	if err := h.meta.CreateInvitation(r.Context(), newInv); err != nil {
		http.Error(w, "create invitation: "+err.Error(), http.StatusInternalServerError)
		return
	}

	subject := "You're invited to KissOPS"
	body := fmt.Sprintf(
		"You've been invited to join the %s organization as a %s.\n\nAccept (valid 7 days):\n%s/invite/accept?token=%s\n\nIf you weren't expecting this, ignore this email.",
		string(orgID), old.Role, h.baseURL, url.QueryEscape(token),
	)
	if err := h.smtp.Send(r.Context(), old.Email, subject, body); err != nil {
		slog.Error("members: invitation resend email not sent", "org", orgID, "invitation", newInv.ID, "err", err)
	}

	http.Redirect(w, r, "/members?resent="+url.QueryEscape(old.Email), http.StatusSeeOther)
}

func (h *MembersHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	tmpl, ok := h.tmpl[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}
