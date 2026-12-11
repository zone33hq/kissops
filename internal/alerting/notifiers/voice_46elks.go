// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package notifiers — 46elks voice-call notifier.
//
// Places a phone call via the 46elks Calls API (https://46elks.com/docs/calls).
// At call time we POST to /a1/calls with:
//
//	from          — our purchased 46elks number (env)
//	to            — the channel's phone number
//	voice_start   — a public callback URL that returns 46elks call-flow JSON
//
// When the call is answered, 46elks GETs voice_start and follows the returned
// JSON instructions. We point voice_start back at our own /voice/calls/{alert}
// route (signed with an HMAC) so the callback handler can look up the alert
// and return a text-to-speech "play" directive describing severity + title,
// then hang up.
//
// v1 scope: play TTS, hang up. No DTMF acknowledgement — users acknowledge
// from the dashboard or SMS link. Adding DTMF would require persisting call
// state and exposing an ack endpoint; deferred to a follow-up.

package notifiers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
)

// ElksConfig is the env-derived configuration for the 46elks voice notifier.
type ElksConfig struct {
	APIUsername    string
	APIPassword    string
	FromNumber     string
	CallbackBase   string // e.g. "https://app.kissops.io" — no trailing slash
	CallbackSecret string // HMAC key for the voice_start URL signature
	// Transport carries requests to the provider; nil is
	// http.DefaultTransport. Set from netguard.Policy.FixedTransport so
	// the outbound proxy applies.
	Transport http.RoundTripper
}

// Complete reports whether all required fields are set.
func (c ElksConfig) Complete() bool {
	return c.APIUsername != "" && c.APIPassword != "" && c.FromNumber != "" &&
		c.CallbackBase != "" && c.CallbackSecret != ""
}

// Voice46elks is the notifier for kind="voice". Managed channel — channel
// config carries only {"phone": …}.
type Voice46elks struct {
	cfg        ElksConfig
	httpClient *http.Client
	apiURL     string // overridable in tests
}

func NewVoice46elks(cfg ElksConfig) *Voice46elks {
	if !cfg.Complete() {
		slog.Warn("notifiers: 46elks voice disabled, missing credentials")
		return nil
	}
	return &Voice46elks{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 10 * time.Second, Transport: cfg.Transport},
		apiURL:     "https://api.46elks.com/a1/calls",
	}
}

func (v *Voice46elks) Kind() domain.NotificationKind { return domain.NotifyVoice }

func (v *Voice46elks) Send(ctx context.Context, ch domain.NotificationChannel, n alerting.Notification) error {
	phone := strings.TrimSpace(ch.Config["phone"])
	if !phoneE164.MatchString(phone) {
		return fmt.Errorf("voice channel %s: invalid phone %q (want E.164 e.g. +33612345678)", ch.ID, phone)
	}

	sig := SignVoiceCallback(v.cfg.CallbackSecret, string(ch.OrgID), string(n.AlertID))
	voiceStart := fmt.Sprintf("%s/voice/calls/%s/%s?sig=%s",
		strings.TrimRight(v.cfg.CallbackBase, "/"),
		url.PathEscape(string(ch.OrgID)),
		url.PathEscape(string(n.AlertID)),
		url.QueryEscape(sig),
	)

	form := url.Values{}
	form.Set("from", v.cfg.FromNumber)
	form.Set("to", phone)
	form.Set("voice_start", voiceStart)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.apiURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.SetBasicAuth(v.cfg.APIUsername, v.cfg.APIPassword)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("46elks call: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

// SignVoiceCallback returns the HMAC-SHA256 (hex, truncated) signature for a
// (org, alert) pair. Used both by the notifier (when constructing
// voice_start) and the callback handler (when verifying incoming 46elks
// requests). 16 hex chars (64 bits) is plenty to prevent enumeration while
// keeping the URL short.
func SignVoiceCallback(secret, orgID, alertID string) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(orgID + "|" + alertID))
	return hex.EncodeToString(h.Sum(nil))[:16]
}
