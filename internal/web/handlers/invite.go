// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// InviteMetaStore is the narrow MetaStore subset the invite handler needs.
type InviteMetaStore interface {
	auth.SessionStore
	LookupInvitationByToken(ctx context.Context, token string) (*domain.Invitation, error)
	AcceptInvitation(ctx context.Context, token string, userID domain.UserID, at time.Time) error
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	CreateUser(ctx context.Context, u *domain.User) error
}

// InviteHandler handles the public invitation-acceptance flow:
//
//	GET  /invite/accept?token=… — show confirmation page
//	POST /invite/accept         — accept invitation, create/lookup user, issue session
type InviteHandler struct {
	meta       InviteMetaStore
	signer     *auth.Signer
	tmpl       map[string]*template.Template
	sessionTTL time.Duration
}

// NewInviteHandler constructs an InviteHandler.
func NewInviteHandler(meta InviteMetaStore, signer *auth.Signer, tmpl map[string]*template.Template, sessionTTL time.Duration) *InviteHandler {
	return &InviteHandler{meta: meta, signer: signer, tmpl: tmpl, sessionTTL: sessionTTL}
}

// Show handles GET /invite/accept?token=…
func (h *InviteHandler) Show(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	ctx := r.Context()
	now := time.Now().UTC()

	data := map[string]any{
		"Token":          token,
		"Email":          "",
		"Role":           "",
		"OrgID":          "",
		"ExistingUser":   false,
		"EmailLocalPart": "",
		"Error":          "",
	}

	if token == "" {
		data["Error"] = "This invitation link is missing a token."
		h.render(w, r, data)
		return
	}

	inv, err := h.meta.LookupInvitationByToken(ctx, token)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			data["Error"] = "This invitation is invalid or has been revoked."
		} else {
			slog.Error("invite: LookupInvitationByToken failed", "err", err)
			data["Error"] = "Something went wrong. Please try again."
		}
		h.render(w, r, data)
		return
	}

	if errMsg := invitationStateError(inv, now); errMsg != "" {
		data["Email"] = inv.Email
		data["OrgID"] = inv.OrgID
		data["Error"] = errMsg
		h.render(w, r, data)
		return
	}

	data["Email"] = inv.Email
	data["Role"] = inv.Role
	data["OrgID"] = inv.OrgID
	data["EmailLocalPart"] = emailLocalPart(inv.Email)

	existing, err := h.meta.GetUserByEmail(ctx, strings.ToLower(strings.TrimSpace(inv.Email)))
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		slog.Error("invite: GetUserByEmail failed", "err", err)
		data["Error"] = "Something went wrong. Please try again."
		h.render(w, r, data)
		return
	}
	data["ExistingUser"] = existing != nil

	h.render(w, r, data)
}

// Accept handles POST /invite/accept
func (h *InviteHandler) Accept(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	token := r.FormValue("token")
	ctx := r.Context()
	now := time.Now().UTC()

	data := map[string]any{
		"Token":          token,
		"Email":          "",
		"Role":           "",
		"OrgID":          "",
		"ExistingUser":   false,
		"EmailLocalPart": "",
		"Error":          "",
	}

	if token == "" {
		data["Error"] = "This invitation link is missing a token."
		h.render(w, r, data)
		return
	}

	inv, err := h.meta.LookupInvitationByToken(ctx, token)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			data["Error"] = "This invitation is invalid or has been revoked."
		} else {
			slog.Error("invite: LookupInvitationByToken failed", "err", err)
			data["Error"] = "Something went wrong. Please try again."
		}
		h.render(w, r, data)
		return
	}

	data["Email"] = inv.Email
	data["Role"] = inv.Role
	data["OrgID"] = inv.OrgID
	data["EmailLocalPart"] = emailLocalPart(inv.Email)

	if errMsg := invitationStateError(inv, now); errMsg != "" {
		data["Error"] = errMsg
		h.render(w, r, data)
		return
	}

	// Look up or create the user.
	normalizedEmail := strings.ToLower(strings.TrimSpace(inv.Email))
	var userID domain.UserID

	existing, err := h.meta.GetUserByEmail(ctx, normalizedEmail)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		slog.Error("invite: GetUserByEmail failed", "err", err)
		data["Error"] = "Something went wrong. Please try again."
		h.render(w, r, data)
		return
	}

	if existing != nil {
		userID = existing.ID
		data["ExistingUser"] = true
	} else {
		newUserID := domain.UserID("usr_" + randID(12))
		u := &domain.User{
			ID:           newUserID,
			Email:        normalizedEmail,
			PasswordHash: nil, // magic-link only
			CreatedAt:    now,
		}
		if err := h.meta.CreateUser(ctx, u); err != nil {
			slog.Error("invite: CreateUser failed", "user", newUserID, "err", err)
			data["Error"] = "Failed to create your account. Please try again."
			h.render(w, r, data)
			return
		}
		userID = newUserID
	}

	// Accept invitation (transactional: marks accepted + inserts membership).
	if err := h.meta.AcceptInvitation(ctx, token, userID, now); err != nil {
		slog.Error("invite: AcceptInvitation failed", "err", err)
		data["Error"] = "Failed to accept invitation. It may have already been used or expired."
		h.render(w, r, data)
		return
	}

	// Issue session cookie and redirect to home.
	if err := auth.IssueSessionCookie(ctx, w, r, h.meta, h.signer, userID, h.sessionTTL); err != nil {
		slog.Error("invite: IssueSessionCookie failed", "err", err)
		data["Error"] = "Account created but session could not be started. Try logging in."
		h.render(w, r, data)
		return
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// invitationStateError returns a human-readable error message if the invitation
// is in an invalid state, or "" if it is valid.
func invitationStateError(inv *domain.Invitation, now time.Time) string {
	if inv.AcceptedAt != nil {
		return "This invitation has already been accepted."
	}
	if inv.RevokedAt != nil {
		return "This invitation has been revoked."
	}
	if inv.ExpiresAt.Before(now) {
		return "This invitation has expired."
	}
	return ""
}

// emailLocalPart returns the local part of an email address (before @).
func emailLocalPart(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) == 2 {
		return parts[0]
	}
	return email
}

func (h *InviteHandler) render(w http.ResponseWriter, r *http.Request, data map[string]any) {
	tmpl, ok := h.tmpl["invite_accept"]
	if !ok {
		http.Error(w, "template not found: invite_accept", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		slog.Error("invite: template execute failed", "err", err)
	}
}
