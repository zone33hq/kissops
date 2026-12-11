// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourney_TCPMonitorGoesDownWithDetail drives the generic "tcp" monitor
// kind end to end: create it against a live loopback listener, tick the real
// uptime runner and see the row read ok; close the listener, advance the
// fixture clock, tick again, and see the row read down with a "connection
// refused" detail line (internal/probes/kind_tcp.go's tcpKind.Probe /
// shortErr), then tick the evaluator and see an open alert whose summary
// names the host and "connection refused" — the final review's Critical
// (ListActiveMonitors used to filter kind='uptime', so a tcp monitor never
// opened an alert at all) and Important #2 (the summary must be the kind's
// own Target and the last ping's Detail, not the HTTP-shaped sentence).
//
// Deterministic by construction: TickUptime blocks until every worker has
// recorded its PingEvent (see apptest.App.TickUptime), so there is no sleep
// or poll anywhere in this test, and MonitorsHandler.List reads the ping
// events TickUptime just wrote synchronously.
func TestJourney_TCPMonitorGoesDownWithDetail(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("journey/tcp: listen: %v", err)
			}

			s := a.Admin()
			s.PostForm("/monitors", url.Values{
				"kind":                   {"tcp"},
				"name":                   {"db"},
				"project_id":             {string(a.Seed().ProjectID)},
				"cfg_host":               {ln.Addr().String()},
				"expected_every_seconds": {"60"},
			}).MustRedirect()

			a.TickUptime()
			if page := s.Get("/monitors").MustOK().Body; !strings.Contains(page, "&#9679; ok") {
				t.Fatalf("journey/tcp: expected an ok row after the listener answered; body:\n%s", page)
			}

			// Listener gone: the next probe dials a closed port and fails
			// with "connection refused". Advancing the fake clock is not
			// what makes the row read down — MonitorsHandler.List classifies
			// off the last PingEvent's real-time status, not a.Clock (see
			// TickUptime's doc comment) — but it exercises the evaluator
			// pass the same way a real operator's next tick would, without
			// changing what this test asserts.
			// Three failed probes, not one: UptimeDown damps flapping and
			// pages only once the confirmation window
			// (alerting.uptimeConfirmSamples) is all failures, so a single
			// tick here would correctly open nothing.
			ln.Close()
			for i := 0; i < 3; i++ {
				a.Clock.Advance(time.Minute)
				a.TickUptime()
			}
			a.TickEvaluator()

			// "&#9679; down", not a bare "down": base.html's nav chrome
			// renders class="dropdown relative" on every page (the settings
			// menu), so a bare Contains("down") would pass regardless of
			// this row's actual state.
			page := s.Get("/monitors").MustOK().Body
			if !strings.Contains(page, "&#9679; down") || !strings.Contains(page, "refused") {
				t.Fatalf("journey/tcp: expected a down row with a refused detail; body:\n%s", page)
			}

			// The evaluator pass above (TickEvaluator) is what opens the
			// alert; assert it landed and that its summary is built from the
			// tcp kind's own Target (the host:port) and the ping's Detail,
			// not the empty m.URL a tcp monitor never has.
			alerts := s.Get("/alerts").MustOK()
			alerts.Contains("Uptime monitor down: db")
			alerts.Contains(ln.Addr().String())
			alerts.Contains("refused")
		})
	}
}

// TestJourney_NtfyChannelSendsTest drives the ntfy webhook preset end to end
// through the actual UI path: GET the preset-prefilled form
// (ChannelsHandler.NewForm renders header_key[]/header_value[]/body_template
// straight from notifiers.PresetByID("ntfy") — see
// channels_form_webhook_fields in channels_list.html), submit only what a
// user picking that preset actually types (name + the three params — never
// the preset's own headers/body, which the real form field values already
// carry), fire "Send test" through the real HTTP server, and inspect the
// request the (real) webhook notifier made against a fake ntfy endpoint —
// path, bearer auth, a non-empty body and the Title header the preset's
// template fills in. Asserting on the captured request rather than the HTMX
// toast is deliberate: the toast only proves Send returned nil, not that the
// request it made was correct.
//
// The minimal POST below (params only, no header_key/header_value/
// body_template) only produces a channel with the preset's real headers and
// body because buildChannelConfig (internal/web/handlers/channels.go)
// applies a request-wins-unless-blank merge for method/headers/body_template
// itself — ChannelsHandler.Create used not to get that merge at all (only
// the JSON API did, redundantly, in channels_api.go), so this same POST used
// to persist an empty-bodied, header-less channel through the HTML path.
func TestJourney_NtfyChannelSendsTest(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))

			var got *http.Request
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Clone(r.Context())
				body, _ = io.ReadAll(r.Body)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			s := a.Admin()

			// The card the user clicked GETs this exact URL (channels_list.html's
			// preset grid: hx-get="/channels/new?kind={{.Kind}}&preset={{.Preset}}").
			// Confirm the rendered form is really the ntfy one — the param
			// inputs the user fills in, and the Title header already prefilled
			// from the preset, not something the user typed.
			newForm := s.Get("/channels/new?kind=webhook&preset=ntfy").MustOK().Body
			for _, want := range []string{`name="param_topic"`, `name="param_token"`, `name="header_key" value="Title"`} {
				if !strings.Contains(newForm, want) {
					t.Fatalf("journey/ntfy: /channels/new?preset=ntfy form missing %s; body:\n%s", want, newForm)
				}
			}

			s.PostForm("/channels", url.Values{
				"kind": {"webhook"}, "preset_id": {"ntfy"}, "name": {"ops"},
				"param_server": {srv.URL}, "param_topic": {"ops"}, "param_token": {"tk"},
			}).MustRedirect()

			id := a.OnlyChannelID(t)
			s.PostForm("/channels/"+string(id)+"/test", nil)

			if got == nil {
				t.Fatal("journey/ntfy: no request reached the fake ntfy server")
			}
			if got.URL.Path != "/ops" {
				t.Errorf("journey/ntfy: path = %q, want /ops", got.URL.Path)
			}
			if auth := got.Header.Get("Authorization"); auth != "Bearer tk" {
				t.Errorf("journey/ntfy: Authorization = %q, want %q", auth, "Bearer tk")
			}
			if len(body) == 0 {
				t.Error("journey/ntfy: request body was empty")
			}
			if got.Header.Get("Title") == "" {
				t.Error("journey/ntfy: Title header was not set")
			}
		})
	}
}
