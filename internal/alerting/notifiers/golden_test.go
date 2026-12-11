// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package notifiers — golden payload tests.
//
// One golden per channel that exists in this package: webhook, email, SMS
// (OVH), voice (46elks). The goldens hold the exact bytes each channel puts
// on the wire for a single fixed alert, so a change to what Slack, a webhook,
// an inbox, a phone or a call receives shows up as a reviewable diff instead
// of a 3am surprise.
//
// Regenerate after an intended change with `make test-golden-update`, then
// read the diff before committing it.
package notifiers

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/notify"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/*.golden.*")

// fixtureNotification is the single alert every golden renders. Every field is
// fixed — FiredAt included — so the payloads are reproducible.
func fixtureNotification() alerting.Notification {
	return alerting.Notification{
		AlertID:  "al_golden",
		Severity: domain.SeverityCritical,
		Title:    "checkout: ZeroDivisionError",
		Summary:  "12 events in 5m across 3 hosts",
		Link:     "https://ops.example/alerts/al_golden",
		Project:  "shop",
		Host:     "web-1",
		FiredAt:  time.Date(2026, 9, 10, 8, 30, 0, 0, time.UTC),
	}
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	compareGolden(t, filepath.Join("testdata", name), got)
}

// compareGolden compares got against the golden file at path, or writes it
// when -update is passed. Shared by every golden test in this package,
// including the one-file-per-preset goldens in presets_test.go.
func compareGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden %s; run: make test-golden-update", path)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s changed.\n--- want\n%s\n--- got\n%s\nIf the new payload is intended, run make test-golden-update and review the diff.", path, want, got)
	}
}

// renderRequest runs ch through the real Webhook.Send against a local test
// server and returns the received request as a canonical JSON document:
// {"method":.., "host":.. (the preset's own rendered scheme+host, proving its
// params rendered — empty for a pasted-URL preset with nothing of its own to
// render), "url":.. (path+query only — host-independent so the golden is
// stable across runs), "headers":{sorted name: value}, "body":<string>}.
func renderRequest(t *testing.T, ch domain.NotificationChannel, n alerting.Notification) []byte {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()

	cfg := make(map[string]string, len(ch.Config))
	for k, v := range ch.Config {
		cfg[k] = v
	}
	redirected, host := renderTestURL(t, cfg, n, srv.URL)
	cfg["url_template"] = redirected
	ch.Config = cfg

	if err := newLoopbackWebhook().Send(context.Background(), ch, n); err != nil {
		t.Fatalf("send: %v", err)
	}
	method, uri, hdr, body := rec.snapshot()
	doc := map[string]any{
		"method":  method,
		"host":    host,
		"url":     uri,
		"headers": notifierHeaders(hdr),
		"body":    string(body),
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// canonJSON renders a payload as indented JSON with map keys sorted, so key
// order can never cause a false diff.
func canonJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// recorder captures one outbound request. The httptest handler runs on the
// server's goroutine while the test reads after Send returns, so the fields
// are mutex-guarded.
type recorder struct {
	mu     sync.Mutex
	method string
	uri    string
	header http.Header
	body   []byte
}

func (r *recorder) handler(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.method, r.uri, r.header, r.body = req.Method, req.URL.RequestURI(), req.Header.Clone(), b
	w.WriteHeader(http.StatusOK)
}

func (r *recorder) snapshot() (method, uri string, header http.Header, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.method, r.uri, r.header.Clone(), append([]byte(nil), r.body...)
}

// transportHeaders are added by net/http itself, not by the notifier. They are
// not part of the payload contract, so they stay out of the golden.
var transportHeaders = map[string]bool{
	"Accept-Encoding": true,
	"User-Agent":      true,
	"Content-Length":  true,
	"Host":            true,
}

func notifierHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		if transportHeaders[k] {
			continue
		}
		out[k] = strings.Join(v, ", ")
	}
	return out
}

// TestWebhookPayloadGolden covers the webhook channel. The webhook body is
// entirely user-templated, so the payloads production actually owns are the
// presets in presets/*.json — Slack, Discord, Teams and Telegram included.
// All of them go through the real Send, over a real HTTP round-trip, into one
// golden.
func TestWebhookPayloadGolden(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()

	w := newLoopbackWebhook()
	out := map[string]any{}
	for _, p := range Presets() {
		cfg := map[string]string{
			"preset_id":     p.ID,
			"method":        p.Method,
			"url_template":  p.URLTemplate,
			"headers_json":  EncodeHeaders(p.Headers),
			"body_template": p.BodyTemplate,
		}
		for k, v := range p.Sample {
			cfg["param_"+k] = v
		}
		redirected, host := renderTestURL(t, cfg, fixtureNotification(), srv.URL)
		cfg["url_template"] = redirected
		ch := domain.NotificationChannel{
			ID: "ch_golden", OrgID: "org_golden", Name: "alerts", Kind: domain.NotifyWebhook,
			Config: cfg,
		}
		if err := w.Send(context.Background(), ch, fixtureNotification()); err != nil {
			t.Fatalf("preset %s: %v", p.ID, err)
		}
		method, uri, hdr, body := rec.snapshot()
		entry := map[string]any{
			"method":      method,
			"host":        host,
			"request_uri": uri,
			"headers":     notifierHeaders(hdr),
		}
		// A JSON body is stored parsed so the golden is readable and key order
		// can never cause a false diff; anything else is stored verbatim.
		var v any
		if len(body) > 0 && json.Unmarshal(body, &v) == nil {
			entry["body"] = v
		} else {
			entry["body"] = string(body)
		}
		out[p.ID] = entry
	}
	checkGolden(t, "webhook_alert.golden.json", canonJSON(t, out))
}

// renderTestURLE fully renders cfg's url_template through the exact same
// renderText/FuncMap path Send uses — so a preset whose template misspells a
// param reference (e.g. "{{.Prams.server}}" instead of "{{.Params.server}}")
// fails right here, the same way it would fail for real — then swaps only
// the rendered URL's scheme and host for base's, so the request actually
// lands on the local test server. An empty (or path-only) url_template, as
// pasted-URL presets ship, renders to the bare test server URL unchanged.
//
// Returns the redirected, already-rendered url_template to feed to Send, and
// the original rendered scheme+host (empty when there was none to render) —
// recorded in the golden separately from the host-independent path+query, so
// the golden still proves the preset's own params rendered into the host.
//
// This returns an error instead of calling t.Fatal so a test can assert on
// the failure directly: a failing subtest under t.Run always marks its
// parent failed too (for `go test`'s reporting), so "prove this errors"
// cannot be expressed by nesting a Fatal-ing helper in a subtest expected to
// fail — it has to be a plain returned error.
func renderTestURLE(cfg map[string]string, n alerting.Notification, base string) (redirected, host string, err error) {
	data := BuildTmplData(domain.NotificationChannel{Config: cfg}, n)
	rendered, err := renderText("url", cfg["url_template"], data)
	if err != nil {
		return "", "", fmt.Errorf("url template: %w", err)
	}
	u, err := url.Parse(rendered)
	if err != nil {
		return "", "", fmt.Errorf("rendered url %q: %w", rendered, err)
	}
	if u.Host != "" {
		host = u.Scheme + "://" + u.Host
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", "", fmt.Errorf("test server url %q: %w", base, err)
	}
	u.Scheme, u.Host = b.Scheme, b.Host
	return u.String(), host, nil
}

// renderTestURL is renderTestURLE for the golden tests themselves, which want
// a hard test failure (not an error to check) when a preset's URL doesn't
// render.
func renderTestURL(t *testing.T, cfg map[string]string, n alerting.Notification, base string) (redirected, host string) {
	t.Helper()
	redirected, host, err := renderTestURLE(cfg, n, base)
	if err != nil {
		t.Fatal(err)
	}
	return redirected, host
}

// TestRenderTestURL_MisspelledParamFails proves the golden harness actually
// executes a preset's url_template through the real template engine — a
// preset shipped with a typo like "{{.Prams.server}}" (the struct field is
// "Params") must fail to render. The previous text-splicing testURLTemplate
// never rendered the template at all, so a typo like this would have gone
// unnoticed: it spliced on the literal prefix "{{" without ever asking
// whether the field inside it existed.
func TestRenderTestURL_MisspelledParamFails(t *testing.T) {
	p := Preset{
		ID: "typo-demo", Method: "POST", URLFixed: true,
		URLTemplate: "{{.Prams.server}}/message",
		Params:      []Param{{Key: "server", Label: "Server", Required: true}},
		Sample:      map[string]string{"server": "https://gotify.example.com"},
	}
	cfg := map[string]string{"preset_id": p.ID, "url_template": p.URLTemplate, "method": p.Method}
	for k, v := range p.Sample {
		cfg["param_"+k] = v
	}

	_, _, err := renderTestURLE(cfg, fixtureNotification(), "http://127.0.0.1:1")
	if err == nil {
		t.Fatal("expected the misspelled .Prams field to fail rendering, but it passed")
	}
	if !strings.Contains(err.Error(), "Prams") {
		t.Errorf("expected the error to name the misspelled field, got: %v", err)
	}
}

// TestEmailPayloadGolden covers the email channel. The golden is the exact
// RFC-5322 message handed to the SMTP transport — headers and body — which is
// what lands in the on-call inbox.
func TestEmailPayloadGolden(t *testing.T) {
	var msg []byte
	smtpClient := notify.New(notify.SMTPConfig{
		Host: "smtp.example.com", Port: 587, From: "alerts@kissops.example",
	}).WithSendMail(func(_ string, _ smtp.Auth, _ string, _ []string, m []byte) error {
		msg = append([]byte(nil), m...)
		return nil
	})
	ch := domain.NotificationChannel{
		ID: "ch_golden", OrgID: "org_golden", Name: "oncall mail", Kind: domain.NotifyEmail,
		Config: map[string]string{"to_address": "oncall@example.com"},
	}
	if err := NewEmail(smtpClient).Send(context.Background(), ch, fixtureNotification()); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "email_alert.golden.txt", msg)
}

// TestSMSPayloadGolden covers the SMS channel. The golden is the OVH job
// request body; the 160-char message the phone displays is its "message"
// field. The signed headers are covered by TestSMSOVH_PostsSignedRequest and
// stay out of the golden: they are derived from the body, so a payload change
// would otherwise diff twice.
func TestSMSPayloadGolden(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()

	n := NewSMSOVH(OVHConfig{
		Endpoint:       srv.URL,
		ApplicationKey: "AK",
		AppSecret:      "SS",
		ConsumerKey:    "CK",
		ServiceName:    "sms-golden-1",
		Sender:         "KissOPS",
	})
	if n == nil {
		t.Fatal("notifier should be configured")
	}
	// Pin the clock: the OVH timestamp must never leak into a payload diff.
	n.now = func() time.Time { return time.Date(2026, 9, 10, 8, 30, 0, 0, time.UTC) }

	ch := domain.NotificationChannel{
		ID: "ch_golden", OrgID: "org_golden", Name: "oncall sms", Kind: domain.NotifySMS,
		Config: map[string]string{"phone": "+33612345678"},
	}
	if err := n.Send(context.Background(), ch, fixtureNotification()); err != nil {
		t.Fatal(err)
	}
	_, _, _, body := rec.snapshot()
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("sms body is not JSON: %s", body)
	}
	checkGolden(t, "sms_alert.golden.json", canonJSON(t, v))
}

// TestVoicePayloadGolden covers the voice channel: the form 46elks receives,
// including the signed voice_start callback URL it will fetch to get the
// spoken call flow.
func TestVoicePayloadGolden(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()

	n := NewVoice46elks(ElksConfig{
		APIUsername:    "elks-user",
		APIPassword:    "elks-pass",
		FromNumber:     "+33999999999",
		CallbackBase:   "https://ops.example",
		CallbackSecret: "golden-hmac-secret",
	})
	if n == nil {
		t.Fatal("notifier must construct")
	}
	n.apiURL = srv.URL

	ch := domain.NotificationChannel{
		ID: "ch_golden", OrgID: "org_golden", Name: "oncall phone", Kind: domain.NotifyVoice,
		Config: map[string]string{"phone": "+33612345678"},
	}
	if err := n.Send(context.Background(), ch, fixtureNotification()); err != nil {
		t.Fatal(err)
	}
	_, _, _, body := rec.snapshot()
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatalf("voice body is not a form: %s", body)
	}
	out := map[string]string{}
	for k := range form {
		out[k] = form.Get(k)
	}
	checkGolden(t, "voice_alert.golden.json", canonJSON(t, out))
}
