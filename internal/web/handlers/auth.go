// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

type AuthDeps struct {
	Meta       AuthMetaStore
	Signer     *auth.Signer
	Templates  map[string]*template.Template
	SessionTTL time.Duration
	Throttle   *auth.Throttle
}

// dummyHash is compared against when the email is unknown or has no
// password, so a miss costs the same bcrypt work as a wrong password and
// response time does not reveal which addresses exist.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("kissops-no-such-user"), 12)

type AuthMetaStore interface {
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	CreateSession(ctx context.Context, s *domain.Session) error
	RevokeSession(ctx context.Context, token string) error
}

func (d *AuthDeps) ShowLogin(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	switch r.URL.Query().Get("error") {
	case "link_invalid":
		data["MagicError"] = "That sign-in link is invalid or expired. Request a new one."
	case "session_failed":
		data["MagicError"] = "Couldn't start a session. Try again."
	}
	d.render(w, r, "login", data)
}

func (d *AuthDeps) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		d.render(w, r, "login", map[string]any{"Error": "Invalid form"})
		return
	}
	email := r.FormValue("email")
	pass := r.FormValue("password")
	now := time.Now().UTC()
	if !d.Throttle.Check(r, email, now) {
		d.renderStatus(w, r, "login", map[string]any{"Error": "Invalid email or password", "Email": email}, http.StatusTooManyRequests)
		return
	}
	u, err := d.Meta.GetUserByEmail(r.Context(), email)
	hash := dummyHash
	if err == nil && u.PasswordHash != nil {
		hash = u.PasswordHash
	}
	// err must be checked before u.PasswordHash: u is nil on a miss.
	if cmp := bcrypt.CompareHashAndPassword(hash, []byte(pass)); cmp != nil || err != nil || u.PasswordHash == nil {
		d.Throttle.RecordFailure(r, email, now)
		d.render(w, r, "login", map[string]any{"Error": "Invalid email or password", "Email": email})
		return
	}
	if err := auth.IssueSessionCookie(r.Context(), w, r, d.Meta, d.Signer, u.ID, d.SessionTTL); err != nil {
		http.Error(w, "session: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (d *AuthDeps) renderStatus(w http.ResponseWriter, r *http.Request, page string, data map[string]any, code int) {
	tmpl, ok := d.Templates[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}

func (d *AuthDeps) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sess"); err == nil {
		if val, ok := d.Signer.Verify(c.Value); ok {
			_ = d.Meta.RevokeSession(r.Context(), val)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "sess", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: d.Signer.Secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (d *AuthDeps) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	d.renderStatus(w, r, page, data, http.StatusOK)
}
