// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/grouping"
)

func TestSentryStoreShieldsBeforePublish(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: &domain.IngestToken{Token: "abc", OrgID: "o1", ProjectID: "p1"}}, bus, grouping.NewHasher())
	body := `{"event_id":"0123456789abcdef0123456789abcdef","timestamp":"2026-09-13T10:00:00Z","platform":"python",
		"message":"boom GET /login?password=hunter2-secret",
		"request":{"url":"https://x/r?token=reset-tok-98765","headers":{"Authorization":"Bearer abcDEF123456789xyz"},"cookies":"sid=cookie-val-5555"}}`
	req := httptest.NewRequest(http.MethodPost, "/api/1/store/", strings.NewReader(body))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(bus.events) != 1 {
		t.Fatalf("want 1 published event, got %d", len(bus.events))
	}
	e := bus.events[0]
	for _, got := range []string{e.Message, e.Request.URL, e.Request.Headers["Authorization"], e.Request.Cookies} {
		for _, secret := range []string{"hunter2-secret", "reset-tok-98765", "abcDEF123456789xyz", "cookie-val-5555"} {
			if strings.Contains(got, secret) {
				t.Errorf("secret %q reached the bus in %q", secret, got)
			}
		}
	}
	if e.GroupKey == "" {
		t.Error("group key must still be computed")
	}
}

func TestSentryEnvelopeShieldsErrorEvent(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: &domain.IngestToken{Token: "abc", OrgID: "o1", ProjectID: "p1"}}, bus, grouping.NewHasher())
	item := `{"event_id":"0123456789abcdef0123456789abcdef","platform":"python","message":"boom GET /login?password=hunter2-secret"}`
	env := "{}\n" + `{"type":"event"}` + "\n" + item + "\n"
	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/", strings.NewReader(env))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=abc")
	w := httptest.NewRecorder()
	h.ServeEnvelope(w, req)
	if w.Code != http.StatusAccepted || len(bus.events) != 1 {
		t.Fatalf("status=%d events=%d body=%s", w.Code, len(bus.events), w.Body.String())
	}
	if strings.Contains(bus.events[0].Message, "hunter2-secret") {
		t.Fatalf("envelope event reached the bus unshielded: %q", bus.events[0].Message)
	}
}

// TestSentryStoreAcceptsCookiesObject pins the send_default_pii shape: Python
// and Node SDKs send request.cookies as an object, which used to fail the
// whole event with a 400.
func TestSentryStoreAcceptsCookiesObject(t *testing.T) {
	for name, cookies := range map[string]string{
		"object": `{"sessionid":"cookie-val-5555","theme":"dark"}`,
		"pairs":  `[["sessionid","cookie-val-5555"]]`,
		"string": `"sessionid=cookie-val-5555"`,
	} {
		t.Run(name, func(t *testing.T) {
			bus := &fakeBus{}
			h := NewSentryHandler(&fakeTokenLookup{tok: &domain.IngestToken{Token: "abc", OrgID: "o1", ProjectID: "p1"}}, bus, grouping.NewHasher())
			body := `{"event_id":"0123456789abcdef0123456789abcdef","platform":"python","message":"boom",
				"request":{"url":"https://x/r","cookies":` + cookies + `}}`
			req := httptest.NewRequest(http.MethodPost, "/api/1/store/", strings.NewReader(body))
			req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=abc")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusAccepted {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if len(bus.events) != 1 || bus.events[0].Request == nil {
				t.Fatalf("want 1 published event with a request, got %d", len(bus.events))
			}
			if got := bus.events[0].Request.Cookies; got != "[Filtered]" {
				t.Fatalf("Cookies = %q, want [Filtered]", got)
			}
		})
	}
}

func TestSentryCookiesFlatten(t *testing.T) {
	for in, want := range map[string]string{
		`"a=b; c=d"`:                       "a=b; c=d",
		`{"theme":"dark","sid":"x","n":1}`: "n=1; sid=x; theme=dark",
		`[["sid","x"],["theme","dark"]]`:   "sid=x; theme=dark",
		`null`:                             "",
		`42`:                               "",
	} {
		var c sentryCookies
		if err := json.Unmarshal([]byte(in), &c); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if string(c) != want {
			t.Errorf("%s -> %q, want %q", in, c, want)
		}
	}
}

func TestSentryEnvelopeShieldsTransactionName(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: &domain.IngestToken{Token: "abc", OrgID: "o1", ProjectID: "p1"}}, bus, grouping.NewHasher())
	item := `{"type":"transaction","transaction":"GET /reset?token=reset-tok-98765","start_timestamp":1757757600,"timestamp":1757757601,"contexts":{"trace":{"op":"http.server"}}}`
	env := "{}\n" + `{"type":"transaction"}` + "\n" + item + "\n"
	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/", strings.NewReader(env))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key=abc")
	w := httptest.NewRecorder()
	h.ServeEnvelope(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(bus.txs) != 1 {
		t.Fatalf("want 1 transaction, got %d (check the item shape against sentryTxPayload)", len(bus.txs))
	}
	if strings.Contains(bus.txs[0].Name, "reset-tok-98765") {
		t.Fatalf("transaction name kept the token: %q", bus.txs[0].Name)
	}
}

func TestLogsShieldRawBeforeBusAndFirehose(t *testing.T) {
	h, bus, fh, _ := newLogsHandlerFixture(true)
	body := `{"events":[
		{"ts":"2026-09-13T10:00:00Z","level":"info","source":"web","raw":"login GET /login?password=hunter2-secret ok"},
		{"ts":"2026-09-13T10:00:01Z","level":"info","source":"web","raw":{"msg":"call","api_key":"k-TESTONLY-123"}},
		{"ts":"2026-09-13T10:00:02Z","level":"info","source":"web","raw":"GET /static/app.css?token=static-tok-4444 200"}
	]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/logs/access", strings.NewReader(body))
	req.SetPathValue("category", "access")
	req.Header.Set("Authorization", "Bearer abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d", w.Code)
	}
	secrets := []string{"hunter2-secret", "k-TESTONLY-123", "static-tok-4444"}
	for _, l := range bus.logs {
		for _, s := range secrets {
			if strings.Contains(string(l.Raw), s) {
				t.Errorf("secret %q reached the bus: %s", s, l.Raw)
			}
		}
	}
	evs, _ := fh.Since("p1", time.Unix(0, 0))
	if len(evs) != 3 {
		t.Fatalf("firehose should see 3 rows (2 routed + 1 dropped static), got %d", len(evs))
	}
	for _, e := range evs {
		for _, s := range secrets {
			if strings.Contains(string(e.Raw), s) {
				t.Errorf("secret %q reached the live tail (%s): %s", s, e.Outcome, e.Raw)
			}
		}
	}
}

func TestAlertsShieldTitleSummaryPayload(t *testing.T) {
	meta := &fakeRoutingMeta{key: &domain.RoutingKey{Token: "rk_secret", OrgID: "o1", ProjectID: "p1"}}
	h := NewAlertsHandler(meta)
	body := `{"dedup_key":"d1","title":"db login failed with Bearer hunter2-secret","summary":"see https://u:pw-secret-1@db.internal/","payload":{"api_key":"k-TESTONLY-123","host":"db-1"}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(meta.opens) != 1 {
		t.Fatalf("want 1 open, got %d", len(meta.opens))
	}
	a := meta.opens[0]
	all := a.Title + " " + a.Summary + " " + string(a.Payload)
	for _, s := range []string{"hunter2-secret", "pw-secret-1", "k-TESTONLY-123"} {
		if strings.Contains(all, s) {
			t.Errorf("secret %q stored on the alert: %s", s, all)
		}
	}
	if !strings.Contains(string(a.Payload), `"host":"db-1"`) || a.DedupKey != "d1" {
		t.Errorf("non-sensitive payload and dedup key must survive: %s / %s", a.Payload, a.DedupKey)
	}
}
