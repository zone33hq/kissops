// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
)

// TestWebhookNotifier_LegacyURLFallback verifies the backwards-compat path —
// pre-migration rows that stored config under "url" still work even though
// the new schema uses "url_template".
func TestWebhookNotifier_LegacyURLFallback(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	w := newLoopbackWebhook()
	err := w.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Kind: domain.NotifyWebhook, Config: map[string]string{
			"url":           srv.URL,
			"body_template": `{"id":"{{.Alert.ID}}"}`,
		}},
		alerting.Notification{AlertID: "al_1", Title: "x", Severity: domain.SeverityError, Summary: "y"})
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(gotBody, &p); err != nil {
		t.Fatalf("body not JSON: %v; raw=%s", err, string(gotBody))
	}
	if p["id"] != "al_1" {
		t.Fatalf("expected templated alert ID, got %v", p)
	}
}

// TestWebhookNotifier_TemplatedURLAndHeaders covers the new flexibility:
// GET method with a templated URL (Telegram-style) and a templated header
// value (Bearer token pattern).
func TestWebhookNotifier_TemplatedURLAndHeaders(t *testing.T) {
	var gotURL string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.String()
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	headers := EncodeHeaders([]HeaderKV{
		{Key: "Authorization", Value: "Bearer test-{{.Channel.Name}}"},
	})

	w := newLoopbackWebhook()
	err := w.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Name: "myhook", Kind: domain.NotifyWebhook, Config: map[string]string{
			"method":       "GET",
			"url_template": srv.URL + `/send?text={{.Alert.Title | urlquery}}`,
			"headers_json": headers,
		}},
		alerting.Notification{AlertID: "al_1", Title: "DB Down & Broken", Severity: domain.SeverityCritical})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotURL, "text=DB+Down+%26+Broken") {
		t.Errorf("expected url-encoded title in URL, got %q", gotURL)
	}
	if gotAuth != "Bearer test-myhook" {
		t.Errorf("expected templated Authorization header, got %q", gotAuth)
	}
}

// TestWebhookNotifier_RejectsCRLFInHeader is the CRLF-injection guard.
func TestWebhookNotifier_RejectsCRLFInHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	headers := EncodeHeaders([]HeaderKV{
		// Template produces "evil\r\nX-Injected: yes" — must be rejected.
		{Key: "X-Bad", Value: "evil\r\nX-Injected: yes"},
	})
	w := newLoopbackWebhook()
	err := w.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Kind: domain.NotifyWebhook, Config: map[string]string{
			"method":        "POST",
			"url_template":  srv.URL,
			"headers_json":  headers,
			"body_template": `{}`,
		}},
		alerting.Notification{AlertID: "al_1", Title: "x"})
	if err == nil || !strings.Contains(err.Error(), "CR/LF") {
		t.Fatalf("expected CRLF-rejection error, got %v", err)
	}
}

// TestWebhookNotifier_DefaultsContentTypeForJSONBody covers the convenience
// default: if the user did not set Content-Type and a body is present, we
// assume JSON.
func TestWebhookNotifier_DefaultsContentTypeForJSONBody(t *testing.T) {
	var gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	w := newLoopbackWebhook()
	err := w.Send(context.Background(),
		domain.NotificationChannel{ID: "ch", Kind: domain.NotifyWebhook, Config: map[string]string{
			"method":        "POST",
			"url_template":  srv.URL,
			"body_template": `{"k":"v"}`,
		}},
		alerting.Notification{AlertID: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if gotCT != "application/json" {
		t.Errorf("default Content-Type, got %q", gotCT)
	}
}

// TestWebhookNotifier_EmptyRenderedHeaderOmitted covers the conditional-
// header case (ntfy's Authorization: {{if .Params.token}}Bearer {{...}}{{end}}):
// Send must not set the header at all when its rendered value is empty, but
// must still set it when the template renders something.
func TestWebhookNotifier_EmptyRenderedHeaderOmitted(t *testing.T) {
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	headers := EncodeHeaders([]HeaderKV{
		{Key: "Authorization", Value: `{{if .Params.token}}Bearer {{.Params.token}}{{end}}`},
	})

	send := func(params map[string]string) http.Header {
		cfg := map[string]string{
			"method":       "POST",
			"url_template": srv.URL,
			"headers_json": headers,
		}
		for k, v := range params {
			cfg["param_"+k] = v
		}
		w := newLoopbackWebhook()
		if err := w.Send(context.Background(),
			domain.NotificationChannel{ID: "ch", Kind: domain.NotifyWebhook, Config: cfg},
			alerting.Notification{AlertID: "al_1", Title: "x"}); err != nil {
			t.Fatal(err)
		}
		return gotHeaders
	}

	if got := send(nil); len(got.Values("Authorization")) != 0 {
		t.Errorf("empty rendered header: expected Authorization to be absent, got %v", got.Values("Authorization"))
	}
	if got := send(map[string]string{"token": "secret123"}); got.Get("Authorization") != "Bearer secret123" {
		t.Errorf("non-empty rendered header: expected Authorization present, got %q", got.Get("Authorization"))
	}
}

// TestWebhookNotifier_ErrorsDoNotLeakRenderedURL covers item 5 of the final
// review, and its own re-review follow-up: none of the three sites Send can
// error from — a non-2xx response, a request-build failure (bad URL), or a
// transport failure (dial/TLS/guard) — may name the rendered destination URL
// in the returned error. For a url_fixed preset like Telegram that URL
// carries the bot token in its path, and this error reaches the "Send test"
// toast, the server log, and (once delivery starts failing repeatedly) an
// alert's history — none of which should ever hold a channel's secret.
func TestWebhookNotifier_ErrorsDoNotLeakRenderedURL(t *testing.T) {
	const token = "SECRET123"

	t.Run("HTTP 4xx response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		w := newLoopbackWebhook()
		err := w.Send(context.Background(),
			domain.NotificationChannel{ID: "ch1", Kind: domain.NotifyWebhook, Config: map[string]string{
				"url_template": srv.URL + "/bot" + token + "/sendMessage",
			}},
			alerting.Notification{AlertID: "al_1", Title: "x"})
		if err == nil {
			t.Fatal("want an error for HTTP 401")
		}
		if strings.Contains(err.Error(), token) {
			t.Fatalf("error leaks the rendered URL: %v", err)
		}
		if !strings.Contains(err.Error(), "ch1") {
			t.Fatalf("error should name the channel: %v", err)
		}
	})

	t.Run("dial failure", func(t *testing.T) {
		w := newLoopbackWebhook()
		err := w.Send(context.Background(),
			domain.NotificationChannel{ID: "ch1", Kind: domain.NotifyWebhook, Config: map[string]string{
				"url_template": "http://127.0.0.1:1/bot" + token + "/sendMessage",
			}},
			alerting.Notification{AlertID: "al_1", Title: "x"})
		if err == nil {
			t.Fatal("want an error for a dial failure")
		}
		if strings.Contains(err.Error(), token) {
			t.Fatalf("error leaks the rendered URL: %v", err)
		}
		if !strings.Contains(err.Error(), "ch1") {
			t.Fatalf("error should name the channel: %v", err)
		}
	})

	// build request failure: http.NewRequestWithContext's own url.Parse
	// rejects the rendered URL, wrapping the failure in a *url.Error whose
	// Error() also embeds the URL verbatim — a third leak site distinct from
	// the two above (webhook.go:81). A raw, unescaped space in the host
	// portion of the URL is what fails url.Parse ("invalid character \" \"
	// in host name"); a space in the path is silently percent-encoded and
	// never reaches this branch, so the token has to land in the host to
	// exercise it — a realistic shape for a preset that templates a
	// subdomain from a param, not just a path segment like Telegram's.
	t.Run("build request failure (bad character in the host)", func(t *testing.T) {
		badToken := "SEC RET123"
		w := newLoopbackWebhook()
		err := w.Send(context.Background(),
			domain.NotificationChannel{ID: "ch1", Kind: domain.NotifyWebhook, Config: map[string]string{
				"url_template": "https://{{.Params.token}}.example.com/webhook",
				"param_token":  badToken,
			}},
			alerting.Notification{AlertID: "al_1", Title: "x"})
		if err == nil {
			t.Fatal("want an error for an unparseable URL")
		}
		if strings.Contains(err.Error(), badToken) {
			t.Fatalf("error leaks the rendered URL (token): %v", err)
		}
		if !strings.Contains(err.Error(), "ch1") {
			t.Fatalf("error should name the channel: %v", err)
		}
	})
}

func TestWebhookRefusesBlockedDestination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	w := NewWebhook().WithTransport(netguard.Policy{AllowPrivate: false}.Transport())
	ch := domain.NotificationChannel{ID: "ch1", Config: map[string]string{"url_template": srv.URL}}
	err := w.Send(context.Background(), ch, alerting.Notification{})
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
}

// newLoopbackWebhook opts a test out of the default strict policy so it can
// post to an httptest server on 127.0.0.1. The guard still runs (link-local
// and metadata stay refused); only private and loopback are allowed.
func newLoopbackWebhook() *Webhook {
	return NewWebhook().WithTransport(netguard.Policy{AllowPrivate: true}.Transport())
}

// A notifier nobody wired must not post to loopback, a private network or
// cloud metadata: the default transport is the strict netguard one.
func TestWebhookNotifier_DefaultRefusesLoopback(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hit = true }))
	defer srv.Close()
	ch := domain.NotificationChannel{ID: "ch1", Config: map[string]string{"url_template": srv.URL}}
	err := NewWebhook().Send(context.Background(), ch, alerting.Notification{})
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("Send to loopback with the default transport: err=%v, want ErrBlocked", err)
	}
	if hit {
		t.Fatal("the loopback server was reached")
	}
}
