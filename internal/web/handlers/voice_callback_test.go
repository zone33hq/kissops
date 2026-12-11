// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/domain"
)

type fakeVoiceMeta struct {
	alerts map[string]*domain.Alert
}

func (f *fakeVoiceMeta) GetAlert(_ context.Context, orgID domain.OrgID, id domain.AlertID) (*domain.Alert, error) {
	a, ok := f.alerts[string(orgID)+"|"+string(id)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return a, nil
}

func TestVoiceCallback_ForbiddenOnBadSig(t *testing.T) {
	h := NewVoiceCallbackHandler(&fakeVoiceMeta{}, "secret")
	r := httptest.NewRequest(http.MethodGet, "/voice/calls/org_1/al_1?sig=nope", nil)
	r.SetPathValue("org_id", "org_1")
	r.SetPathValue("alert_id", "al_1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", w.Code)
	}
}

func TestVoiceCallback_ServesPlayInstructionsWhenSigOK(t *testing.T) {
	meta := &fakeVoiceMeta{alerts: map[string]*domain.Alert{
		"org_1|al_1": {
			ID: "al_1", OrgID: "org_1",
			Severity: domain.SeverityCritical, Title: "DB primary down",
		},
	}}
	h := NewVoiceCallbackHandler(meta, "secret")

	sig := notifiers.SignVoiceCallback("secret", "org_1", "al_1")
	r := httptest.NewRequest(http.MethodGet, "/voice/calls/org_1/al_1?sig="+sig, nil)
	r.SetPathValue("org_id", "org_1")
	r.SetPathValue("alert_id", "al_1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d; body=%s", w.Code, w.Body.String())
	}
	var reply struct {
		Play, Next string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("body not JSON: %v; body=%s", err, w.Body.String())
	}
	if reply.Next != "hangup" {
		t.Errorf("next = %q, want hangup", reply.Next)
	}
	if !strings.HasPrefix(reply.Play, "text:") {
		t.Errorf("play should start with text: (TTS); got %q", reply.Play)
	}
	if !strings.Contains(reply.Play, "critical") {
		t.Errorf("play should mention severity; got %q", reply.Play)
	}
	if !strings.Contains(reply.Play, "DB primary down") {
		t.Errorf("play should include title; got %q", reply.Play)
	}
}

func TestVoiceCallback_GenericHangupOnMissingAlert(t *testing.T) {
	meta := &fakeVoiceMeta{alerts: map[string]*domain.Alert{}}
	h := NewVoiceCallbackHandler(meta, "secret")
	sig := notifiers.SignVoiceCallback("secret", "org_1", "al_1")
	r := httptest.NewRequest(http.MethodGet, "/voice/calls/org_1/al_1?sig="+sig, nil)
	r.SetPathValue("org_id", "org_1")
	r.SetPathValue("alert_id", "al_1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 (generic hangup), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "hangup") {
		t.Errorf("expected hangup directive, got %s", w.Body.String())
	}
}
