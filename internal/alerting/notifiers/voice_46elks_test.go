// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
)

func TestVoice46elks_DisabledWhenCredsMissing(t *testing.T) {
	if n := NewVoice46elks(ElksConfig{}); n != nil {
		t.Errorf("expected nil notifier when creds are missing")
	}
}

func TestVoice46elks_PostsBasicAuthCall(t *testing.T) {
	var gotBody string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	n := NewVoice46elks(ElksConfig{
		APIUsername:    "u",
		APIPassword:    "p",
		FromNumber:     "+33999999999",
		CallbackBase:   "https://kissops.example",
		CallbackSecret: "hmac-secret",
	})
	if n == nil {
		t.Fatal("notifier must construct")
	}
	n.apiURL = srv.URL // redirect to httptest

	err := n.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", OrgID: "org_1", Kind: domain.NotifyVoice, Config: map[string]string{"phone": "+33612345678"}},
		alerting.Notification{AlertID: "al_abc", Title: "DB down", Severity: domain.SeverityCritical})
	if err != nil {
		t.Fatal(err)
	}

	// Basic auth check.
	const wantUserPass = "u:p"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUserPass))
	if gotAuth != wantAuth {
		t.Errorf("auth header: got %q want %q", gotAuth, wantAuth)
	}

	form, err := url.ParseQuery(gotBody)
	if err != nil {
		t.Fatalf("body not form-encoded: %v; body=%q", err, gotBody)
	}
	if form.Get("to") != "+33612345678" {
		t.Errorf("to = %q", form.Get("to"))
	}
	if form.Get("from") != "+33999999999" {
		t.Errorf("from = %q", form.Get("from"))
	}
	vs := form.Get("voice_start")
	if !strings.HasPrefix(vs, "https://kissops.example/voice/calls/org_1/al_abc?sig=") {
		t.Errorf("voice_start URL shape: %q", vs)
	}
	// The signature embedded in the URL must match what SignVoiceCallback
	// produces for the same (secret, org, alert).
	expected := SignVoiceCallback("hmac-secret", "org_1", "al_abc")
	if !strings.Contains(vs, "sig="+expected) {
		t.Errorf("expected sig=%s in voice_start, got %s", expected, vs)
	}
}

func TestVoice46elks_RejectsBadPhone(t *testing.T) {
	n := NewVoice46elks(ElksConfig{
		APIUsername: "u", APIPassword: "p", FromNumber: "+1234567890",
		CallbackBase: "https://x.io", CallbackSecret: "s",
	})
	err := n.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", OrgID: "org_1", Config: map[string]string{"phone": "0612345678"}},
		alerting.Notification{Title: "x"})
	if err == nil || !strings.Contains(err.Error(), "E.164") {
		t.Fatalf("expected E.164 error, got %v", err)
	}
}

func TestSignVoiceCallback_BindsOrgAndAlert(t *testing.T) {
	a := SignVoiceCallback("secret", "org_1", "al_1")
	if len(a) != 16 {
		t.Errorf("sig length = %d, want 16 hex chars", len(a))
	}
	// Same inputs → same sig.
	if SignVoiceCallback("secret", "org_1", "al_1") != a {
		t.Error("non-deterministic")
	}
	// Different org with same alert → different sig (binding test).
	if SignVoiceCallback("secret", "org_2", "al_1") == a {
		t.Error("signature must depend on org_id")
	}
}
