// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

const (
	magicTokenBytes = 32
	magicTTL        = 15 * time.Minute
	magicRateLimit  = 5 // max requests per email per window
	magicRateWindow = 1 * time.Hour
)

// MagicMetaStore is the narrow MetaStore subset used by MagicHandler.
type MagicMetaStore interface {
	SessionStore
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	CreateMagicLink(ctx context.Context, m *domain.MagicLink) error
	ConsumeMagicLink(ctx context.Context, token string, at time.Time) (*domain.MagicLink, error)
}

// MagicHandler handles the magic-link login flow:
//
//	POST /login/magic  — request a link
//	GET  /login/magic/{token} — consume a link
type MagicHandler struct {
	meta       MagicMetaStore
	smtp       *notify.SMTP
	signer     *Signer
	baseURL    string
	sessionTTL time.Duration

	perEmail *Limiter
	throttle *Throttle

	// spawn runs the SMTP send off the request goroutine, so a known address
	// does not take measurably longer to answer than an unknown one (the
	// send is tens to hundreds of milliseconds; a miss is sub-millisecond).
	// Overridden in tests to run synchronously so assertions don't race it.
	spawn func(func())
}

// NewMagicHandler constructs a MagicHandler.
func NewMagicHandler(meta MagicMetaStore, smtp *notify.SMTP, signer *Signer, baseURL string, sessionTTL time.Duration) *MagicHandler {
	return &MagicHandler{
		meta:       meta,
		smtp:       smtp,
		signer:     signer,
		baseURL:    strings.TrimRight(baseURL, "/"),
		sessionTTL: sessionTTL,
		perEmail:   NewLimiter(magicRateLimit, magicRateWindow),
		spawn:      func(f func()) { go f() },
	}
}

// WithThrottle adds the shared per-IP limit on top of the per-email one.
func (h *MagicHandler) WithThrottle(t *Throttle) *MagicHandler {
	h.throttle = t
	return h
}

// sentTmpl is the inline confirmation page shown after a magic-link request.
var sentTmpl = template.Must(template.New("sent").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Check your inbox · KissOPS</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
</head>
<body style="font-family:system-ui,sans-serif;max-width:480px;margin:4rem auto;padding:0 1rem;color:#e2e8f0;background:#0f172a">
<h1 style="font-size:1.5rem;font-weight:600;margin-bottom:1rem">Check your inbox</h1>
<p>If <strong>{{.Email}}</strong> is registered, a sign-in link is on the way (valid 15 minutes).</p>
<p style="margin-top:2rem"><a href="/login" style="color:#818cf8">← Back to sign in</a></p>
</body>
</html>`))

// Request handles POST /login/magic — issues a magic link for the given email.
//
// Timing-safe: always returns 200 with the same generic message regardless of
// whether the email is a registered user, rate-limited, or invalid.
func (h *MagicHandler) Request(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		// Still return 200 — leaking parse errors not needed.
		h.writeSent(w, "")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))

	// Validate minimal shape; return 200 unconditionally.
	if email == "" || !strings.Contains(email, "@") {
		h.writeSent(w, email)
		return
	}

	now := time.Now().UTC()

	// Rate-limit: skip DB insert and email but still return 200 (429 if the
	// limit itself is what refused this attempt).
	if !h.perEmail.Allow(email, now) || (h.throttle != nil && !h.throttle.PerIP.Allow(ClientIP(r, h.throttle.Trusted), now)) {
		w.WriteHeader(http.StatusTooManyRequests)
		h.writeSent(w, email)
		return
	}

	ctx := r.Context()

	// Look up user. Same page, no mail for an unknown address: the response
	// does not reveal whether it exists, and the instance is not a relay for
	// strangers.
	u, err := h.meta.GetUserByEmail(ctx, email)
	if err != nil {
		h.writeSent(w, email)
		return
	}
	userID := &u.ID

	tok, err := newMagicToken()
	if err != nil {
		// Unlikely but non-fatal from the user's perspective.
		slog.Error("magic-link: token generation failed", "err", err)
		h.writeSent(w, email)
		return
	}

	link := &domain.MagicLink{
		Token:     tok,
		Email:     email,
		UserID:    userID,
		CreatedAt: now,
		ExpiresAt: now.Add(magicTTL),
	}
	if err := h.meta.CreateMagicLink(ctx, link); err != nil {
		slog.Error("magic-link: CreateMagicLink failed", "user", u.ID, "err", err)
		// Return 200 — don't reveal whether we persisted.
		h.writeSent(w, email)
		return
	}

	// Send email off the request goroutine and answer immediately: a
	// synchronous SMTP round trip here would make the known-address path
	// measurably slower than the unknown-address path above, which is a
	// timing side channel for account enumeration. context.WithoutCancel
	// detaches the send from the request's own context, so the client
	// disconnecting (or a handler timeout) does not abort a send already
	// queued. No-op when SMTP host is empty (dev mode).
	subject := "Sign in to KissOPS"
	body := fmt.Sprintf(
		"Click here to sign in (valid for 15 minutes):\n\n%s/login/magic/%s\n\nIf you didn't request this, ignore this email.",
		h.baseURL, tok,
	)
	sendCtx := context.WithoutCancel(ctx)
	h.spawn(func() {
		if err := h.smtp.Send(sendCtx, email, subject, body); err != nil {
			// Log but do not expose SMTP errors to the caller.
			slog.Error("magic-link: SMTP send failed", "user", u.ID, "err", err)
		}
	})

	h.writeSent(w, email)
}

// Consume handles GET /login/magic/{token} — validates and consumes the token,
// then issues a session cookie and redirects to /.
func (h *MagicHandler) Consume(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		http.Redirect(w, r, "/login?error=link_invalid", http.StatusSeeOther)
		return
	}

	ctx := r.Context()
	now := time.Now().UTC()

	link, err := h.meta.ConsumeMagicLink(ctx, token, now)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			http.Redirect(w, r, "/login?error=link_invalid", http.StatusSeeOther)
			return
		}
		slog.Error("magic-link: ConsumeMagicLink error", "err", err)
		http.Redirect(w, r, "/login?error=link_invalid", http.StatusSeeOther)
		return
	}

	// Token consumed but no associated user (email never became a user).
	if link.UserID == nil {
		http.Redirect(w, r, "/login?error=link_invalid", http.StatusSeeOther)
		return
	}

	if err := IssueSessionCookie(ctx, w, r, h.meta, h.signer, *link.UserID, h.sessionTTL); err != nil {
		slog.Error("magic-link: IssueSessionCookie failed", "err", err)
		http.Redirect(w, r, "/login?error=session_failed", http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// newMagicToken generates 32 random bytes, base64url-encoded.
func newMagicToken() (string, error) {
	b := make([]byte, magicTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// writeSent renders the generic "check your inbox" confirmation page.
func (h *MagicHandler) writeSent(w http.ResponseWriter, email string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = sentTmpl.Execute(w, map[string]string{"Email": email})
}
