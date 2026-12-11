// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
)

func TestOVHSignature_DeterministicAndPrefixed(t *testing.T) {
	a := ovhSignature("APP_SECRET", "CONSUMER", "POST", "https://eu.api.ovh.com/1.0/sms/svc/jobs", `{"x":1}`, "1700000000")
	b := ovhSignature("APP_SECRET", "CONSUMER", "POST", "https://eu.api.ovh.com/1.0/sms/svc/jobs", `{"x":1}`, "1700000000")
	if a != b {
		t.Errorf("non-deterministic signature: %q vs %q", a, b)
	}
	if !strings.HasPrefix(a, "$1$") {
		t.Errorf("signature must start with $1$: %q", a)
	}
	// A tiny input change must change the signature.
	c := ovhSignature("APP_SECRET", "CONSUMER", "POST", "https://eu.api.ovh.com/1.0/sms/svc/jobs", `{"x":2}`, "1700000000")
	if a == c {
		t.Errorf("expected signature to change on body change")
	}
}

func TestSMSOVH_DisabledWhenCredsMissing(t *testing.T) {
	if n := NewSMSOVH(OVHConfig{}); n != nil {
		t.Errorf("expected nil notifier when creds are missing, got %T", n)
	}
}

func TestSMSOVH_PostsSignedRequest(t *testing.T) {
	var gotPath string
	var gotHeaders http.Header
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	n := NewSMSOVH(OVHConfig{
		Endpoint:       srv.URL, // override the base URL
		ApplicationKey: "AK",
		AppSecret:      "SS",
		ConsumerKey:    "CK",
		ServiceName:    "sms-test-1",
		Sender:         "KissOPS",
	})
	if n == nil {
		t.Fatal("notifier should be configured")
	}
	// Pin time so the signature in the X-Ovh-Signature header is reproducible.
	n.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }

	err := n.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Kind: domain.NotifySMS, Config: map[string]string{"phone": "+33612345678"}},
		alerting.Notification{AlertID: "al_1", Title: "DB down", Severity: domain.SeverityCritical, Link: "https://k.io/a/1"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/sms/sms-test-1/jobs" {
		t.Errorf("path = %q", gotPath)
	}
	for _, h := range []string{"X-Ovh-Application", "X-Ovh-Consumer", "X-Ovh-Timestamp", "X-Ovh-Signature"} {
		if gotHeaders.Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
	if !strings.HasPrefix(gotHeaders.Get("X-Ovh-Signature"), "$1$") {
		t.Errorf("signature does not start with $1$: %q", gotHeaders.Get("X-Ovh-Signature"))
	}

	var body ovhJobRequest
	if err := json.Unmarshal(gotBody, &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	if len(body.Receivers) != 1 || body.Receivers[0] != "+33612345678" {
		t.Errorf("receivers = %v", body.Receivers)
	}
	if !strings.Contains(body.Message, "DB down") {
		t.Errorf("message missing title: %q", body.Message)
	}
	if !body.NoStopClause {
		t.Errorf("expected noStopClause true")
	}
}

func TestSMSOVH_RejectsBadPhone(t *testing.T) {
	n := NewSMSOVH(OVHConfig{
		Endpoint: "https://eu.api.ovh.com/1.0", ApplicationKey: "AK", AppSecret: "SS",
		ConsumerKey: "CK", ServiceName: "x", Sender: "y",
	})
	if n == nil {
		t.Fatal("notifier must construct with all creds")
	}
	err := n.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Config: map[string]string{"phone": "0612345678"}}, // no leading +
		alerting.Notification{Title: "x"})
	if err == nil || !strings.Contains(err.Error(), "E.164") {
		t.Fatalf("expected E.164 error, got %v", err)
	}
}

func TestSMSOVH_TruncatesMessageTo160(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	n := NewSMSOVH(OVHConfig{
		Endpoint: srv.URL, ApplicationKey: "AK", AppSecret: "SS",
		ConsumerKey: "CK", ServiceName: "svc", Sender: "K",
	})
	err := n.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Config: map[string]string{"phone": "+33612345678"}},
		alerting.Notification{Title: strings.Repeat("X", 500), Severity: domain.SeverityError, Link: "https://k.io/a/1"},
	)
	if err != nil {
		t.Fatal(err)
	}
	var body ovhJobRequest
	_ = json.Unmarshal(gotBody, &body)
	if len(body.Message) > 160 {
		t.Errorf("message length = %d, want ≤160; msg=%q", len(body.Message), body.Message)
	}
	if !strings.HasSuffix(body.Message, "...") {
		t.Errorf("expected ellipsis on truncated message: %q", body.Message)
	}
}
