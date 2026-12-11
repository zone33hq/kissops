// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package notifiers — OVH SMS notifier.
//
// Talks to the OVH SMS API (https://api.ovh.com/console/#/sms) using the
// application-key / consumer-key signed request scheme. The signer is
// hand-rolled (no SDK) because it's three header values and a SHA-1: pulling
// in github.com/ovh/go-ovh would dwarf the actual code with transitive deps.
//
// Credentials live in env vars (OVHConfig is built in wire.go from those):
//
//	OVH_ENDPOINT           — e.g. "ovh-eu" (default) or full base URL
//	OVH_APPLICATION_KEY    — created in the OVH API web console
//	OVH_APPLICATION_SECRET — paired secret
//	OVH_CONSUMER_KEY       — long-lived consumer key (per account)
//	OVH_SMS_SERVICE_NAME   — your SMS service identifier (e.g. "sms-ab1234-1")
//	OVH_SMS_SENDER         — declared sender label (alphanumeric, ≤11 chars)
//
// The channel config carries only the recipient phone number ({"phone": …})
// since this is a "managed" channel — KissOPS pays the OVH bill and bundles
// the cost into the Agency plan.

package notifiers

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // OVH's API signature scheme mandates SHA-1; not our choice, not used for anything else
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
)

// OVHConfig is the env-derived configuration for the OVH SMS notifier.
type OVHConfig struct {
	Endpoint       string // e.g. "ovh-eu"; if a full URL, used as-is
	ApplicationKey string
	AppSecret      string
	ConsumerKey    string
	ServiceName    string
	Sender         string
	// Transport carries requests to the provider; nil is
	// http.DefaultTransport. Set from netguard.Policy.FixedTransport so
	// the outbound proxy applies.
	Transport http.RoundTripper
}

// Complete reports whether all required fields are set. An incomplete config
// disables the notifier (NewSMSOVH returns nil).
func (c OVHConfig) Complete() bool {
	return c.ApplicationKey != "" && c.AppSecret != "" && c.ConsumerKey != "" &&
		c.ServiceName != "" && c.Sender != ""
}

// SMSOVH is the notifier for kind="sms". It delivers via OVH's SMS Gateway.
// Body format is hardcoded (not templated): managed channels prioritise
// simplicity over flexibility — users who need a custom payload should pick
// the webhook channel instead.
type SMSOVH struct {
	cfg        OVHConfig
	httpClient *http.Client
	baseURL    string // populated from Endpoint; resolved at construction
	now        func() time.Time
}

// NewSMSOVH constructs the notifier. Returns nil + logs a warning if any
// required env var is missing — same pattern as the email notifier.
func NewSMSOVH(cfg OVHConfig) *SMSOVH {
	if !cfg.Complete() {
		slog.Warn("notifiers: OVH SMS disabled, missing credentials")
		return nil
	}
	return &SMSOVH{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 10 * time.Second, Transport: cfg.Transport},
		baseURL:    resolveOVHBase(cfg.Endpoint),
		now:        func() time.Time { return time.Now().UTC() },
	}
}

func (s *SMSOVH) Kind() domain.NotificationKind { return domain.NotifySMS }

func (s *SMSOVH) Send(ctx context.Context, ch domain.NotificationChannel, n alerting.Notification) error {
	phone := strings.TrimSpace(ch.Config["phone"])
	if !phoneE164.MatchString(phone) {
		return fmt.Errorf("sms channel %s: invalid phone %q (want E.164 e.g. +33612345678)", ch.ID, phone)
	}

	msg := fmt.Sprintf("[%s] %s — %s", strings.ToUpper(string(n.Severity)), n.Title, n.Link)
	if len(msg) > 160 {
		msg = msg[:157] + "..."
	}

	body, err := json.Marshal(ovhJobRequest{
		Receivers:    []string{phone},
		Message:      msg,
		Sender:       s.cfg.Sender,
		NoStopClause: true,
	})
	if err != nil {
		return err
	}

	urlPath := "/sms/" + s.cfg.ServiceName + "/jobs"
	fullURL := s.baseURL + urlPath

	ts := strconv.FormatInt(s.now().Unix(), 10)
	sig := ovhSignature(s.cfg.AppSecret, s.cfg.ConsumerKey, http.MethodPost, fullURL, string(body), ts)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ovh-Application", s.cfg.ApplicationKey)
	req.Header.Set("X-Ovh-Consumer", s.cfg.ConsumerKey)
	req.Header.Set("X-Ovh-Timestamp", ts)
	req.Header.Set("X-Ovh-Signature", sig)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ovh sms: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

type ovhJobRequest struct {
	Receivers    []string `json:"receivers"`
	Message      string   `json:"message"`
	Sender       string   `json:"sender"`
	NoStopClause bool     `json:"noStopClause"`
}

// ovhSignature computes the X-Ovh-Signature value for a request. The OVH
// scheme is:
//
//	"$1$" + sha1_hex(secret + "+" + consumer + "+" + method + "+" + url +
//	                 "+" + body + "+" + timestamp)
func ovhSignature(secret, consumer, method, url, body, timestamp string) string {
	h := sha1.New() //nolint:gosec // see the import: protocol-mandated
	h.Write([]byte(secret + "+" + consumer + "+" + method + "+" + url + "+" + body + "+" + timestamp))
	return "$1$" + hex.EncodeToString(h.Sum(nil))
}

// resolveOVHBase maps a short endpoint label (e.g. "ovh-eu") to its API base
// URL. If the value already looks like a URL it's returned verbatim.
func resolveOVHBase(endpoint string) string {
	if endpoint == "" {
		endpoint = "ovh-eu"
	}
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return strings.TrimRight(endpoint, "/")
	}
	switch endpoint {
	case "ovh-eu":
		return "https://eu.api.ovh.com/1.0"
	case "ovh-ca":
		return "https://ca.api.ovh.com/1.0"
	case "ovh-us":
		return "https://api.us.ovhcloud.com/1.0"
	case "kimsufi-eu":
		return "https://eu.api.kimsufi.com/1.0"
	case "kimsufi-ca":
		return "https://ca.api.kimsufi.com/1.0"
	case "soyoustart-eu":
		return "https://eu.api.soyoustart.com/1.0"
	case "soyoustart-ca":
		return "https://ca.api.soyoustart.com/1.0"
	default:
		return "https://eu.api.ovh.com/1.0"
	}
}

// phoneE164 matches strict E.164: leading +, country code (1-9), 6-14 more
// digits. The handler enforces this at Create time; the notifier double-checks
// at send time so a manually-edited DB row can't crash the escalator.
var phoneE164 = regexp.MustCompile(`^\+[1-9]\d{6,14}$`)
