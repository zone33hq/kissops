// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"text/template"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
)

// Webhook is the templated outbound HTTP notifier. A single channel carries
// method + URL template + headers (k/v list, values templated) + body
// template, plus a preset_id that the UI uses to remember which dropdown
// option the user picked. Templates are rendered with text/template + FuncMap
// (urlquery, json, htmlescape).
type Webhook struct {
	httpClient *http.Client
}

// NewWebhook returns a notifier that delivers through the strictest outbound
// policy (no private, loopback or link-local destinations) until the caller
// installs the configured one with WithTransport: a notifier that missed its
// wiring fails closed instead of posting to cloud metadata. Tests posting to
// an httptest server on loopback opt out explicitly with WithTransport.
func NewWebhook() *Webhook {
	return &Webhook{httpClient: &http.Client{
		Timeout:   10 * time.Second,
		Transport: netguard.Policy{}.Transport(),
	}}
}

// WithTransport routes deliveries through rt (the netguard transport built
// from the configured policy in production). The channel test button
// surfaces the blocked-destination message verbatim.
func (w *Webhook) WithTransport(rt http.RoundTripper) *Webhook {
	w.httpClient.Transport = rt
	return w
}

func (w *Webhook) Kind() domain.NotificationKind { return domain.NotifyWebhook }

func (w *Webhook) Send(ctx context.Context, ch domain.NotificationChannel, n alerting.Notification) error {
	method := strings.ToUpper(strings.TrimSpace(ch.Config["method"]))
	if method == "" {
		method = http.MethodPost
	}
	urlTmpl := ch.Config["url_template"]
	if urlTmpl == "" {
		// Backward-compat: pre-migration rows stored the URL under "url".
		urlTmpl = ch.Config["url"]
	}
	if urlTmpl == "" {
		return fmt.Errorf("webhook channel %s: missing url_template", ch.ID)
	}

	data := BuildTmplData(ch, n)

	renderedURL, err := renderText("url", urlTmpl, data)
	if err != nil {
		return fmt.Errorf("webhook channel %s: url template: %w", ch.ID, err)
	}

	var body []byte
	if bt := ch.Config["body_template"]; bt != "" {
		rendered, err := renderText("body", bt, data)
		if err != nil {
			return fmt.Errorf("webhook channel %s: body template: %w", ch.ID, err)
		}
		body = []byte(rendered)
	}

	var reqBody *bytes.Reader
	if len(body) > 0 {
		reqBody = bytes.NewReader(body)
	}
	// http.NewRequestWithContext rejects a nil io.Reader for some methods on
	// older Go versions; pass an empty reader to be safe.
	if reqBody == nil {
		reqBody = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, renderedURL, reqBody)
	if err != nil {
		// http.NewRequestWithContext wraps a bad URL (an invalid character
		// from a preset's own template — see the space-in-token test) in a
		// *url.Error, whose Error() embeds renderedURL the same way the
		// transport-error branch below does. Same fix, same reasoning.
		return fmt.Errorf("webhook channel %s: build request: %w", ch.ID, safeErr(err))
	}

	for _, h := range DecodeHeaders(ch.Config["headers_json"]) {
		if h.Key == "" {
			continue
		}
		val, err := renderText("header:"+h.Key, h.Value, data)
		if err != nil {
			return fmt.Errorf("webhook channel %s: header %q: %w", ch.ID, h.Key, err)
		}
		// A conditional header template (e.g. ntfy's optional Authorization:
		// {{if .Params.token}}Bearer {{.Params.token}}{{end}}) renders empty
		// when the guard doesn't apply. Sending an empty header is at best
		// noise and at worst wrong (an empty Authorization header); skip it.
		if val == "" {
			continue
		}
		// CRLF-injection guard: a header value containing \r or \n could
		// smuggle a second header (or split the request). Reject early.
		if strings.ContainsAny(val, "\r\n") {
			return fmt.Errorf("webhook channel %s: header %q contains CR/LF", ch.ID, h.Key)
		}
		req.Header.Set(h.Key, val)
	}
	// Default Content-Type when the user did not set one and a body is being
	// sent. JSON is the overwhelming majority case for webhook integrations.
	if len(body) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := w.httpClient.Do(req)
	if err != nil {
		// http.Client wraps a transport failure in a *url.Error, whose own
		// Error() embeds the request URL verbatim — for a url_fixed preset
		// like Telegram, that URL carries the bot token in its path. safeErr
		// unwraps to the underlying error (a *net.OpError, a
		// *netguard.BlockedError, ...), which never names the URL, only the
		// network address or the guard's own reason. %w keeps errors.Is/As
		// working against that inner error (see TestWebhookRefusesBlockedDestination).
		return fmt.Errorf("webhook channel %s: %w", ch.ID, safeErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook channel %s: HTTP %d", ch.ID, resp.StatusCode)
	}
	return nil
}

// safeErr strips the destination URL out of a transport error before it
// reaches a test-toast, a log line, or an alert's delivery history. Any
// error type but *url.Error passes through unchanged — it names no URL to
// begin with.
func safeErr(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err
	}
	return err
}

// renderText parses and executes a user-supplied template with the shared
// FuncMap. Parsing per call (vs caching) keeps editor changes effective
// immediately and costs microseconds compared to the round-trip.
func renderText(name, tmpl string, data any) (string, error) {
	t, err := template.New(name).Funcs(FuncMap).Parse(tmpl)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
