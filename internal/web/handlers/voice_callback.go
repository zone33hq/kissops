// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package handlers — voice callback for 46elks.
//
// When the notifier (notifiers.Voice46elks) places a call, it tells 46elks to
// fetch this URL the moment the call connects. The reply is a small JSON
// document in 46elks' call-flow format that synthesises a TTS message and
// hangs up.
//
// Security model: this endpoint is unauthenticated (46elks won't carry a
// session cookie) but every URL is HMAC-signed by the notifier with a server
// secret. Mismatched signature → 403. The signature binds both org and alert
// id so a stolen URL for one alert can't be replayed against another.

package handlers

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/domain"
)

// VoiceCallbackMeta is the narrow store interface the callback needs.
type VoiceCallbackMeta interface {
	GetAlert(ctx context.Context, orgID domain.OrgID, id domain.AlertID) (*domain.Alert, error)
}

type VoiceCallbackHandler struct {
	meta   VoiceCallbackMeta
	secret string
}

func NewVoiceCallbackHandler(meta VoiceCallbackMeta, secret string) *VoiceCallbackHandler {
	return &VoiceCallbackHandler{meta: meta, secret: secret}
}

// ServeHTTP responds with the 46elks "voice_start" JSON for the requested
// (org, alert). Route binding: GET /voice/calls/{org_id}/{alert_id}?sig=…
func (h *VoiceCallbackHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.secret == "" {
		http.Error(w, "voice callback not configured", http.StatusServiceUnavailable)
		return
	}
	orgID := r.PathValue("org_id")
	alertID := r.PathValue("alert_id")
	sig := r.URL.Query().Get("sig")

	expected := notifiers.SignVoiceCallback(h.secret, orgID, alertID)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	a, err := h.meta.GetAlert(r.Context(), domain.OrgID(orgID), domain.AlertID(alertID))
	if err != nil || a == nil {
		// Don't leak whether the alert exists — return a generic hangup so
		// 46elks doesn't retry.
		writeVoiceJSON(w, voiceReply{
			Play: "text:KissOPS alert. Open the dashboard to review.",
			Next: "hangup",
		})
		return
	}

	msg := "KissOPS alert. Severity " + string(a.Severity) + ". " +
		sanitizeForTTS(a.Title) + ". Open the dashboard to acknowledge."
	writeVoiceJSON(w, voiceReply{
		Play: "text:" + msg,
		Next: "hangup",
	})
}

// voiceReply mirrors the subset of the 46elks call-flow schema we use. "play"
// with a "text:" prefix is 46elks' built-in TTS shortcut.
type voiceReply struct {
	Play string `json:"play"`
	Next string `json:"next"`
}

func writeVoiceJSON(w http.ResponseWriter, r voiceReply) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r)
}

// sanitizeForTTS strips characters that would either be read awkwardly by the
// TTS engine or break out of the JSON string. Newlines collapse to commas
// (TTS pause). We keep this minimal — the engine itself handles punctuation.
func sanitizeForTTS(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", ", ")
	s = strings.ReplaceAll(s, "\"", "")
	return s
}
