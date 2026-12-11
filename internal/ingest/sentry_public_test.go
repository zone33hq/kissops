// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeMisuse struct {
	calls  int
	origin string
	err    error // returned by RecordBrowserMisuse; nil means success
}

func (f *fakeMisuse) RecordBrowserMisuse(_ context.Context, _ domain.OrgID, _ domain.IngestTokenID, origin string, _ time.Time) error {
	f.calls++
	f.origin = origin
	return f.err
}

func publicTok(origins string) *domain.IngestToken {
	return &domain.IngestToken{ID: "tok_pub", Token: "pub_key", OrgID: "org_1", ProjectID: "p_1",
		Kind: domain.TokenKindPublic, AllowedOrigins: origins}
}

func browserPost(key, origin string, body []byte) *http.Request {
	// The browser SDK authenticates in the query string and sends text/plain
	// so the request needs no preflight.
	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/?sentry_key="+key+"&sentry_version=7", bytes.NewReader(body))
	req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return req
}

func envelopeWith(items ...string) []byte {
	return []byte(`{"event_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sent_at":"2026-09-13T10:00:00Z"}` + "\n" + strings.Join(items, "\n") + "\n")
}

var browserEventItem = `{"type":"event"}` + "\n" + `{"event_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","platform":"javascript","exception":{"values":[{"type":"TypeError","value":"x is undefined","stacktrace":{"frames":[{"filename":"https://shop.example/assets/index-3f2a1c.js","function":"t.render","lineno":1,"colno":48213,"in_app":true}]}}]}}`

func TestSentryPublicToken_AcceptsEventWithCORS(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, bus, fakeHasher{})
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("want 202, got %d %s", rec.Code, rec.Body.String())
	}
	// Empty allowlist: setCORS answers "*" (the exact echo is covered by
	// TestSentryPublicToken_OriginAllowlist, which uses a token with an
	// allowlist).
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("ACAO = %q", got)
	}
	if rec.Header().Get("Vary") != "Origin" || len(bus.events) != 1 {
		t.Fatalf("Vary=%q events=%d", rec.Header().Get("Vary"), len(bus.events))
	}
}

func TestSentryPublicToken_DropsTransactions(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, bus, fakeHasher{})
	tx := `{"type":"transaction"}` + "\n" + `{"event_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","transaction":"GET /x","start_timestamp":1.0,"timestamp":2.0,"contexts":{"trace":{"op":"http.server"}}}`
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelopeWith(tx)))
	if rec.Code != http.StatusAccepted || len(bus.txs) != 0 {
		t.Fatalf("public token must not publish transactions: code=%d txs=%d", rec.Code, len(bus.txs))
	}
}

func TestSentryPublicToken_OriginAllowlist(t *testing.T) {
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("https://shop.example")}, &fakeBus{}, fakeHasher{})
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://evil.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign origin: want 403 without CORS, got %d ACAO=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("listed origin: want 202, got %d", rec.Code)
	}
}

func TestSentryPublicToken_RateLimit(t *testing.T) {
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, &fakeBus{}, fakeHasher{})
	now := time.Date(2026, 9, 13, 10, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	for i := 0; i < publicEventsPerMinute; i++ {
		rec := httptest.NewRecorder()
		h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelopeWith(browserEventItem)))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("event %d: want 202, got %d", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("event %d: want 429, got %d", publicEventsPerMinute+1, rec.Code)
	}
	if rec.Header().Get("Retry-After") != "60" || rec.Header().Get("X-Sentry-Rate-Limits") != "60:error:key" {
		t.Fatalf("backoff headers missing: %v", rec.Header())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatal("429 must still carry CORS or the SDK cannot read the backoff header")
	}
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "X-Sentry-Rate-Limits, Retry-After" {
		t.Fatalf("Access-Control-Expose-Headers = %q: @sentry/browser cannot read the backoff headers without this", got)
	}
	now = now.Add(61 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("after the window: want 202, got %d", rec.Code)
	}
}

func TestSentryServerToken_TripwireFromBrowser(t *testing.T) {
	srv := &domain.IngestToken{ID: "tok_srv", Token: "srvkey", OrgID: "org_1", ProjectID: "p_1"}
	mis := &fakeMisuse{}
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: srv}, bus, fakeHasher{}).WithMisuseRecorder(mis)

	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srvkey", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "server DSN used from a browser: create a public DSN in the project page") {
		t.Fatalf("want 401 naming the fix, got %d %s", rec.Code, rec.Body.String())
	}
	if len(bus.events) != 0 || mis.calls != 1 || mis.origin != "https://shop.example" {
		t.Fatalf("event published=%d misuse calls=%d origin=%q", len(bus.events), mis.calls, mis.origin)
	}
	// A second hit within a minute is refused but not re-recorded.
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srvkey", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusUnauthorized || mis.calls != 1 {
		t.Fatalf("second hit: code=%d misuse calls=%d", rec.Code, mis.calls)
	}
	// Sec-Fetch-Site alone is a browser signal too.
	req := browserPost("srvkey", "", envelopeWith(browserEventItem))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Sec-Fetch-Site: want 401, got %d", rec.Code)
	}
	// The same token from a backend SDK (no Origin) still works unchanged.
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srvkey", "", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusAccepted || len(bus.events) != 1 {
		t.Fatalf("backend path: want 202 and one event, got %d events=%d", rec.Code, len(bus.events))
	}
}

// TestSentryServerToken_TripwireRetriesAfterFailedWrite pins Important-4 of
// the final fix wave: a failed misuse write must not be silently swallowed
// nor suppress the next hit for a minute — the very next request must retry
// the record, not go dark until the per-minute window rolls over.
func TestSentryServerToken_TripwireRetriesAfterFailedWrite(t *testing.T) {
	srv := &domain.IngestToken{ID: "tok_srv5", Token: "srvkey5", OrgID: "org_1", ProjectID: "p_1"}
	mis := &fakeMisuse{err: errors.New("db is down")}
	h := NewSentryHandler(&fakeTokenLookup{tok: srv}, &fakeBus{}, fakeHasher{}).WithMisuseRecorder(mis)

	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srvkey5", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
	// A second hit, still within the same minute, must retry rather than be
	// suppressed by the failed write's stamp.
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srvkey5", "https://shop.example", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
	if mis.calls != 2 {
		t.Fatalf("calls = %d, want 2: a failed write must not be suppressed for a minute", mis.calls)
	}
}

func TestSentryPreflight(t *testing.T) {
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("https://shop.example")}, &fakeBus{}, fakeHasher{})
	req := httptest.NewRequest(http.MethodOptions, "/api/1/envelope/?sentry_key=pub_key", nil)
	req.Header.Set("Origin", "https://shop.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServePreflight(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://shop.example" ||
		rec.Header().Get("Access-Control-Allow-Methods") != "POST, OPTIONS" ||
		rec.Header().Get("Access-Control-Allow-Headers") != "Content-Type, X-Sentry-Auth, Content-Encoding" ||
		rec.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("preflight headers wrong: %d %v", rec.Code, rec.Header())
	}
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServePreflight(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign preflight must answer without CORS: %d %v", rec.Code, rec.Header())
	}
}

// TestSentryEnvelope_RejectsOversizedItemLength pins the fix for the critical
// DoS: an envelope item header may declare a "length" far larger than the
// body actually holds. Before the bound, make([]byte, hdr.Length) allocated
// that many bytes and the process was OOM-killed. Now it is a fast 400.
func TestSentryEnvelope_RejectsOversizedItemLength(t *testing.T) {
	bus := &fakeBus{}
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, bus, fakeHasher{})
	// A tiny body whose event item claims a ~64 TiB length.
	envelope := []byte(`{"event_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}` + "\n" +
		`{"type":"event","length":70368744177664}` + "\n" + `{"message":"x"}` + "\n")
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", envelope))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized item length must be a 400, got %d %s", rec.Code, rec.Body.String())
	}
	if len(bus.events) != 0 {
		t.Fatalf("nothing must be published for a malformed envelope, got %d events", len(bus.events))
	}
}

// TestSentryPreflight_SkipsDBForNonPublicKey pins the fix for the high DoS on
// the OPTIONS route: a preflight must not spend a database lookup on a
// malformed, empty, or server-shaped key, so an unauthenticated flood cannot
// starve the (single-connection) metadata store.
func TestSentryPreflight_SkipsDBForNonPublicKey(t *testing.T) {
	for _, key := range []string{"", "garbage", "kops_looks_like_a_server_key", "pub_" + strings.Repeat("a", maxSentryKeyLen)} {
		look := &fakeTokenLookup{tok: publicTok("https://shop.example")}
		h := NewSentryHandler(look, &fakeBus{}, fakeHasher{})
		req := httptest.NewRequest(http.MethodOptions, "/api/1/envelope/?sentry_key="+key, nil)
		req.Header.Set("Origin", "https://shop.example")
		rec := httptest.NewRecorder()
		h.ServePreflight(rec, req)
		if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("key %q: want bare 204 with no CORS, got %d %v", key, rec.Code, rec.Header())
		}
		if look.calls != 0 {
			t.Fatalf("key %q: must not query the store, got %d lookups", key, look.calls)
		}
	}
	// A well-shaped public key still gets its one lookup and its CORS answer.
	look := &fakeTokenLookup{tok: publicTok("https://shop.example")}
	h := NewSentryHandler(look, &fakeBus{}, fakeHasher{})
	req := httptest.NewRequest(http.MethodOptions, "/api/1/envelope/?sentry_key=pub_key", nil)
	req.Header.Set("Origin", "https://shop.example")
	rec := httptest.NewRecorder()
	h.ServePreflight(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://shop.example" || look.calls != 1 {
		t.Fatalf("well-shaped key: got %d %v calls=%d", rec.Code, rec.Header(), look.calls)
	}
}

func TestSentryPublicToken_BodyCap(t *testing.T) {
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, &fakeBus{}, fakeHasher{})
	oversize := bytes.Repeat([]byte("a"), publicMaxBodyBytes+1)
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("pub_key", "https://shop.example", oversize))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("want 413, got %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatal("413 must still carry CORS: the token already authenticated")
	}
}

func TestSentryServerToken_BodyCapUnaffected(t *testing.T) {
	srv := &domain.IngestToken{ID: "tok_srv2", Token: "srvkey2", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: srv}, &fakeBus{}, fakeHasher{})
	// One byte over the public cap, still far under maxBodyBytes: a server
	// token must not be refused by the public-token cap.
	body := bytes.Repeat([]byte("a"), publicMaxBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/?sentry_key=srvkey2", bytes.NewReader(body))
	req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, req)
	if rec.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("server token must not be capped at the public body limit, got 413")
	}
}

func TestSentryServerToken_TripwireTruncatesLongOrigin(t *testing.T) {
	srv := &domain.IngestToken{ID: "tok_srv3", Token: "srvkey3", OrgID: "org_1", ProjectID: "p_1"}
	mis := &fakeMisuse{}
	h := NewSentryHandler(&fakeTokenLookup{tok: srv}, &fakeBus{}, fakeHasher{}).WithMisuseRecorder(mis)
	longOrigin := "https://" + strings.Repeat("a", 1000) + ".example"
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srvkey3", longOrigin, envelopeWith(browserEventItem)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
	if len(mis.origin) != 255 {
		t.Fatalf("stored origin len = %d, want 255 (truncated)", len(mis.origin))
	}
}

// TestSentryIngest_BrowserOSTagsFromUserAgent pins L2: a real @sentry/browser
// event carries no contexts.browser/contexts.os (Sentry derives those
// server-side), so the ingest request's own User-Agent header is what fills
// the tags added for D10 — but only for browser-originated events, and never
// overwriting a contexts value the SDK did send.
func TestSentryIngest_BrowserOSTagsFromUserAgent(t *testing.T) {
	const chromeMacUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

	t.Run("public token fills browser and os from the User-Agent", func(t *testing.T) {
		bus := &fakeBus{}
		h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, bus, fakeHasher{})
		req := browserPost("pub_key", "https://shop.example", envelopeWith(browserEventItem))
		req.Header.Set("User-Agent", chromeMacUA)
		rec := httptest.NewRecorder()
		h.ServeEnvelope(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("want 202, got %d %s", rec.Code, rec.Body.String())
		}
		if len(bus.events) != 1 {
			t.Fatalf("want 1 published event, got %d", len(bus.events))
		}
		tags := bus.events[0].Tags
		if tags["browser"] != "Chrome 128.0.0" || tags["os"] != "macOS 10.15.7" {
			t.Fatalf("tags = %+v, want browser=%q os=%q", tags, "Chrome 128.0.0", "macOS 10.15.7")
		}
	})

	t.Run("a contexts.browser value from the SDK is never overwritten", func(t *testing.T) {
		bus := &fakeBus{}
		h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("")}, bus, fakeHasher{})
		item := `{"type":"event"}` + "\n" + `{"event_id":"cccccccccccccccccccccccccccccccc","platform":"javascript",` +
			`"contexts":{"browser":{"name":"Firefox","version":"99.0"}},` +
			`"exception":{"values":[{"type":"TypeError","value":"x is undefined"}]}}`
		req := browserPost("pub_key", "https://shop.example", envelopeWith(item))
		req.Header.Set("User-Agent", chromeMacUA)
		rec := httptest.NewRecorder()
		h.ServeEnvelope(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("want 202, got %d %s", rec.Code, rec.Body.String())
		}
		if len(bus.events) != 1 {
			t.Fatalf("want 1 published event, got %d", len(bus.events))
		}
		if got := bus.events[0].Tags["browser"]; got != "Firefox 99.0" {
			t.Fatalf("tags[browser] = %q, want the contexts value %q untouched by the User-Agent fill", got, "Firefox 99.0")
		}
	})

	t.Run("a backend SDK event gets no browser tag from a curl User-Agent", func(t *testing.T) {
		srv := &domain.IngestToken{ID: "tok_srv_ua", Token: "srvkeyua", OrgID: "org_1", ProjectID: "p_1"}
		bus := &fakeBus{}
		h := NewSentryHandler(&fakeTokenLookup{tok: srv}, bus, fakeHasher{})
		item := `{"type":"event"}` + "\n" + `{"event_id":"dddddddddddddddddddddddddddddddd","platform":"python",` +
			`"exception":{"values":[{"type":"ValueError","value":"boom"}]}}`
		req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/?sentry_key=srvkeyua", bytes.NewReader(envelopeWith(item)))
		req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
		req.Header.Set("User-Agent", "curl/8.4.0")
		rec := httptest.NewRecorder()
		h.ServeEnvelope(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("want 202, got %d %s", rec.Code, rec.Body.String())
		}
		if len(bus.events) != 1 {
			t.Fatalf("want 1 published event, got %d", len(bus.events))
		}
		tags := bus.events[0].Tags
		if _, ok := tags["browser"]; ok {
			t.Fatalf("tags = %+v, want no browser tag for a backend SDK event", tags)
		}
		if _, ok := tags["os"]; ok {
			t.Fatalf("tags = %+v, want no os tag for a backend SDK event", tags)
		}
	})
}

func TestSentryPreflight_TruncatesLongOriginEcho(t *testing.T) {
	h := NewSentryHandler(&fakeTokenLookup{tok: publicTok("*.example")}, &fakeBus{}, fakeHasher{})
	// Suffix-matches the *.example allowlist entry, but at 1000+ chars is far
	// past the 255-byte cap on what gets echoed back.
	longOrigin := "https://" + strings.Repeat("a", 1000) + ".example"
	req := httptest.NewRequest(http.MethodOptions, "/api/1/envelope/?sentry_key=pub_key", nil)
	req.Header.Set("Origin", longOrigin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	h.ServePreflight(rec, req)
	got := rec.Header().Get("Access-Control-Allow-Origin")
	if got == "" {
		t.Fatal("want the allowlist match to still succeed on the untruncated origin")
	}
	if len(got) > 255 {
		t.Fatalf("Access-Control-Allow-Origin len = %d, want <= 255", len(got))
	}
}

func serverTok() *domain.IngestToken {
	return &domain.IngestToken{ID: "tok_srv", Token: "srv_key", OrgID: "org_1", ProjectID: "p_1", Kind: domain.TokenKindServer}
}

// A server DSN gets a per-token fuse too, configurable and off at zero.
func TestSentryServerToken_RateLimit(t *testing.T) {
	h := NewSentryHandler(&fakeTokenLookup{tok: serverTok()}, &fakeBus{}, fakeHasher{}).WithServerRate(3)
	now := time.Date(2026, 9, 13, 10, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		h.ServeEnvelope(rec, browserPost("srv_key", "", envelopeWith(browserEventItem)))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("event %d: want 202, got %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srv_key", "", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("4th event: want 429 with Retry-After, got %d %v", rec.Code, rec.Header())
	}
	now = now.Add(61 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeEnvelope(rec, browserPost("srv_key", "", envelopeWith(browserEventItem)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("after the window: want 202, got %d", rec.Code)
	}

	off := NewSentryHandler(&fakeTokenLookup{tok: serverTok()}, &fakeBus{}, fakeHasher{}).WithServerRate(0)
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		off.ServeEnvelope(rec, browserPost("srv_key", "", envelopeWith(browserEventItem)))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("limit off, event %d: want 202, got %d", i+1, rec.Code)
		}
	}
}
