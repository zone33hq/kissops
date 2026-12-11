// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// TokenLookup is a narrow interface implementing only what the ingest handlers need.
type TokenLookup interface {
	LookupIngestToken(ctx context.Context, token string) (*domain.IngestToken, error)
}

// MisuseRecorder stamps a server token that a browser presented (the
// tripwire). Optional: a handler without one still refuses the request.
type MisuseRecorder interface {
	RecordBrowserMisuse(ctx context.Context, orgID domain.OrgID, id domain.IngestTokenID, origin string, at time.Time) error
}

// publicEventsPerMinute is the hardcoded per-public-token rate limit
// (token-model spec, D3). No knob: a public key is abusable by design, and
// the limit is what keeps a flood from filling the disk.
const publicEventsPerMinute = 120

// DefaultServerEventsPerMinute is the per-server-token rate limit when the
// operator sets none (KISSOPS_INGEST_RATE_PER_MINUTE). A server DSN is a
// secret, so this is not abuse control: it is a fuse against a crash loop or
// a runaway retry filling the disk. 100 events a second, sustained, from one
// DSN is far above any healthy service and well below what hurts the box.
const DefaultServerEventsPerMinute = 6000

// publicMaxBodyBytes caps a public token's request body well under
// maxBodyBytes: a real browser error envelope is a few KiB, so 1 MiB is
// generous, and it is what keeps a leaked public key from riding the 10 MiB
// server-token cap at 120 requests/minute (1.2 GiB/min decompressed).
const publicMaxBodyBytes = 1 << 20

// tripwireBody is what a server DSN presented by a browser gets back. The
// text names the fix because the developer reads it in the network tab.
const tripwireBody = "server DSN used from a browser: create a public DSN in the project page"

// maxSentryKeyLen bounds a sentry_key before ServePreflight will spend a
// database lookup on it. A real public key is "pub_" + 40 hex = 44 bytes;
// 64 leaves headroom without letting an attacker send arbitrarily long keys.
const maxSentryKeyLen = 64

// SentryHandler implements POST /api/{project_id}/store/ (legacy single-event)
// and POST /api/{project_id}/envelope/ (modern envelope) for the Sentry SDK.
type SentryHandler struct {
	tokens  TokenLookup
	bus     domain.EventBus
	hasher  domain.Hasher
	misuse  MisuseRecorder
	limiter *auth.Limiter
	// serverLimiter is the per-token fuse for server DSNs; nil means off.
	serverLimiter *auth.Limiter
	serverPerMin  int
	now           func() time.Time

	mu         sync.Mutex
	lastMisuse map[domain.IngestTokenID]time.Time // tripwire writes, at most one a minute per token
}

func NewSentryHandler(tokens TokenLookup, bus domain.EventBus, hasher domain.Hasher) *SentryHandler {
	return &SentryHandler{
		tokens: tokens, bus: bus, hasher: hasher,
		limiter:       auth.NewLimiter(publicEventsPerMinute, time.Minute),
		serverLimiter: auth.NewLimiter(DefaultServerEventsPerMinute, time.Minute),
		serverPerMin:  DefaultServerEventsPerMinute,
		now:           time.Now,
		lastMisuse:    map[domain.IngestTokenID]time.Time{},
	}
}

// WithServerRate sets the per-server-token limit in requests per minute; zero
// or less turns it off.
func (h *SentryHandler) WithServerRate(perMinute int) *SentryHandler {
	h.serverPerMin = perMinute
	h.serverLimiter = nil
	if perMinute > 0 {
		h.serverLimiter = auth.NewLimiter(perMinute, time.Minute)
	}
	return h
}

// WithMisuseRecorder makes the tripwire persist what it saw.
func (h *SentryHandler) WithMisuseRecorder(m MisuseRecorder) *SentryHandler {
	h.misuse = m
	return h
}

// ServeHTTP handles the legacy /store/ endpoint: a single JSON event per POST.
func (h *SentryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tok, r, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, err := h.readTokenBody(tok, r)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	var payload sentryStorePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "json: "+err.Error(), http.StatusBadRequest)
		return
	}
	h.publish(w, r, tok, payload)
}

// ServeEnvelope handles /envelope/: an NDJSON-ish bundle of one envelope
// header followed by alternating item-header / item-body lines.
//
// We process two item types:
//   - type=event       → published as an ErrorEvent (first event only).
//   - type=transaction → published as a TransactionEvent, but only when
//     contexts.trace.op == "http.server". Other ops
//     (queue.task, db.query, ...) are dropped at the door
//     to keep transaction_events bounded.
//
// Everything else (attachment, session, profile, …) is silently ignored.
func (h *SentryHandler) ServeEnvelope(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tok, r, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, err := h.readTokenBody(tok, r)
	if err != nil {
		writeBodyError(w, err)
		return
	}

	errPayload, foundErr, txs, err := extractItemsFromEnvelope(body)
	if err != nil {
		http.Error(w, "envelope: "+err.Error(), http.StatusBadRequest)
		return
	}

	// A public DSN posts error events only (token-model spec, D1). Browser
	// transactions are pageload/navigation and never reach here anyway; this
	// closes the door for a forged http.server one.
	if tok.IsPublic() {
		txs = nil
	}

	// Publish transactions first so a downstream publish failure on the error
	// item still records the perf data — and so an envelope with only
	// transactions still reaches the bus.
	for i := range txs {
		tx := txs[i].toTransactionEvent(tok.OrgID, tok.ProjectID)
		if err := h.bus.PublishTransaction(r.Context(), tx); err != nil {
			http.Error(w, "publish tx: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if foundErr {
		h.publish(w, r, tok, errPayload)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{}`))
}

// authenticate resolves the sentry_key to an ingest token, applies the
// public/server gate, and returns a request whose context is bound to that
// token's org. The request is returned rather than mutated because r is a
// value here (see the tenant-scope bug note in git history).
//
// Public token: CORS headers are set on every response, the Origin must be
// in the allowlist when one is set, and the per-token rate limit applies.
// Server token: a request that carries a browser signal (Origin or
// Sec-Fetch-Site) is refused and recorded — the tripwire of the token-model
// spec, D2 — so a server DSN pasted into a bundle fails at first use.
func (h *SentryHandler) authenticate(w http.ResponseWriter, r *http.Request) (*domain.IngestToken, *http.Request, bool) {
	key := parseSentryKey(r.Header.Get("X-Sentry-Auth"))
	if key == "" {
		// Fall back to the sentry_key query parameter (browser SDKs use this).
		key = r.URL.Query().Get("sentry_key")
	}
	if key == "" {
		http.Error(w, "missing X-Sentry-Auth sentry_key", http.StatusUnauthorized)
		return nil, r, false
	}
	tok, err := h.tokens.LookupIngestToken(r.Context(), key)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			http.Error(w, "unknown sentry_key", http.StatusUnauthorized)
			return nil, r, false
		}
		http.Error(w, "token lookup error", http.StatusInternalServerError)
		return nil, r, false
	}
	// The token is what yields the org, so the storage tenant scope can only be
	// bound now — everything the caller does with this request writes as that
	// tenant.
	r = r.WithContext(tenant.With(r.Context(), tok.OrgID))
	origin := browserOrigin(r)
	now := h.now()

	if !tok.IsPublic() {
		if origin != "" {
			h.recordMisuse(r.Context(), tok, origin, now)
			http.Error(w, tripwireBody, http.StatusUnauthorized)
			return nil, r, false
		}
		if h.serverLimiter != nil && !h.serverLimiter.Allow(string(tok.ID), now) {
			// Sentry SDKs honour these two headers and back off.
			w.Header().Set("Retry-After", "60")
			w.Header().Set("X-Sentry-Rate-Limits", "60::key")
			http.Error(w, fmt.Sprintf("rate limited: %d requests per minute per server DSN (KISSOPS_INGEST_RATE_PER_MINUTE)", h.serverPerMin), http.StatusTooManyRequests)
			return nil, r, false
		}
		return tok, r, true
	}

	if !OriginAllowed(tok.AllowedOrigins, origin) {
		http.Error(w, "origin not allowed for this public DSN", http.StatusForbidden)
		return nil, r, false
	}
	setCORS(w, tok, origin)
	if !h.limiter.Allow(string(tok.ID), now) {
		w.Header().Set("Retry-After", "60")
		w.Header().Set("X-Sentry-Rate-Limits", "60:error:key")
		http.Error(w, "rate limited: 120 events per minute per public DSN", http.StatusTooManyRequests)
		return nil, r, false
	}
	return tok, r, true
}

// readTokenBody reads r's body under the cap that fits tok: publicMaxBodyBytes
// for a public token, the ordinary maxBodyBytes otherwise. Kept as one
// function so ServeHTTP and ServeEnvelope apply the same rule.
func (h *SentryHandler) readTokenBody(tok *domain.IngestToken, r *http.Request) ([]byte, error) {
	if tok.IsPublic() {
		return readBodyMax(r, publicMaxBodyBytes)
	}
	return readBody(r)
}

// recordMisuse persists a tripwire hit at most once a minute per token: a
// shipped bundle hits the tripwire on every page view, and one row update
// per minute is all the banner and the alert need.
func (h *SentryHandler) recordMisuse(ctx context.Context, tok *domain.IngestToken, origin string, now time.Time) {
	if h.misuse == nil {
		return
	}
	h.mu.Lock()
	last, seen := h.lastMisuse[tok.ID]
	if seen && now.Sub(last) < time.Minute {
		h.mu.Unlock()
		return
	}
	h.lastMisuse[tok.ID] = now
	h.mu.Unlock()
	if err := h.misuse.RecordBrowserMisuse(ctx, tok.OrgID, tok.ID, truncateOrigin(origin), now); err != nil {
		slog.Warn("ingest: record browser misuse failed, retried next request", "org", tok.OrgID, "ingest_token", tok.ID, "err", err)
		// The stamp above would otherwise suppress the next hit for a full
		// minute even though nothing was actually recorded; drop it so the
		// very next request retries the write instead of the banner and the
		// alert silently going stale.
		h.mu.Lock()
		delete(h.lastMisuse, tok.ID)
		h.mu.Unlock()
	}
}

// setCORS answers a public token's browser. The origin is echoed when it was
// checked against an allowlist, "*" when the token accepts any — truncated
// first, since it is about to sit in a response header rather than just be
// compared. Vary keeps a shared cache from serving one origin's answer to
// another. Fetch only lets JS read CORS-safelisted response headers unless
// the server names the rest in Access-Control-Expose-Headers —
// @sentry/browser reads X-Sentry-Rate-Limits and Retry-After to back off, so
// without this a rate limited SDK cannot see why and keeps posting at full
// rate.
func setCORS(w http.ResponseWriter, tok *domain.IngestToken, origin string) {
	allow := "*"
	if strings.TrimSpace(tok.AllowedOrigins) != "" && origin != "" {
		allow = truncateOrigin(origin)
	}
	w.Header().Set("Access-Control-Allow-Origin", allow)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Expose-Headers", "X-Sentry-Rate-Limits, Retry-After")
}

// ServePreflight answers OPTIONS on the two Sentry routes. The sentry_key is
// in the query string of the preflight too, so the answer can be exact: CORS
// headers for a public token whose allowlist admits the origin, a bare 204
// otherwise, which the browser treats as a refusal. The Origin used for the
// allowlist match is the raw header value — matching, like authenticate's,
// runs before any truncation; setCORS is what bounds what actually reaches
// the response.
func (h *SentryHandler) ServePreflight(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if tok, err := h.lookupPublicKey(r, r.URL.Query().Get("sentry_key")); err == nil && OriginAllowed(tok.AllowedOrigins, origin) {
		setCORS(w, tok, origin)
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Sentry-Auth, Content-Encoding")
		w.Header().Set("Access-Control-Max-Age", "86400")
	} else {
		// setCORS is what sets Vary on the CORS branch; the bare 204 still
		// varies by Origin (a foreign origin gets no CORS headers at all), so
		// a shared cache must not serve one origin's answer to another here
		// either.
		w.Header().Set("Vary", "Origin")
	}
	w.WriteHeader(http.StatusNoContent)
}

// lookupPublicKey resolves a browser-supplied sentry_key to a public token,
// but only when the key is shaped like one (pub_ prefix, bounded length), so
// a malformed, empty, or server-token key never reaches the database. A
// preflight is a browser-only request and browsers only carry a public DSN,
// so this loses no legitimate traffic — and it keeps an unauthenticated
// OPTIONS flood off the metadata store, which self-hosted SQLite serves from
// a single connection.
func (h *SentryHandler) lookupPublicKey(r *http.Request, key string) (*domain.IngestToken, error) {
	if !strings.HasPrefix(key, "pub_") || len(key) > maxSentryKeyLen {
		return nil, domain.ErrNotFound
	}
	tok, err := h.tokens.LookupIngestToken(r.Context(), key)
	if err != nil {
		return nil, err
	}
	if !tok.IsPublic() {
		return nil, domain.ErrNotFound
	}
	return tok, nil
}

// publish runs the shielded event (toErrorEvent) through the normalizer and
// the bus.
func (h *SentryHandler) publish(w http.ResponseWriter, r *http.Request, tok *domain.IngestToken, payload sentryStorePayload) {
	e := payload.toErrorEvent(tok.OrgID, tok.ProjectID)
	fillBrowserOSFromUserAgent(e, tok, r.UserAgent())
	e.GroupKey = h.hasher.HashError(e)
	if err := h.bus.PublishError(r.Context(), e); err != nil {
		http.Error(w, "publish: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"id":"` + e.ID + `"}`))
}

// fillBrowserOSFromUserAgent fills e.Tags["browser"]/["os"] from the ingest
// request's own User-Agent header when the SDK did not already supply them
// via contexts.browser/contexts.os (toErrorEvent's fold, which always wins
// when present). Real @sentry/browser traffic sends no contexts at all —
// Sentry derives browser/OS server-side — so this is what actually fills the
// tags added for D10; it only applies to browser-originated events (a public
// token, or platform=="javascript" for a server-token SDK proxying browser
// events) so a backend event's server User-Agent (e.g. curl) never lands in
// the tags.
func fillBrowserOSFromUserAgent(e *domain.ErrorEvent, tok *domain.IngestToken, ua string) {
	if !tok.IsPublic() && e.Platform != "javascript" {
		return
	}
	browser, os := parseUserAgent(ua)
	if browser == "" && os == "" {
		return
	}
	if e.Tags == nil {
		e.Tags = map[string]string{}
	}
	if browser != "" {
		if _, ok := e.Tags["browser"]; !ok {
			e.Tags["browser"] = browser
		}
	}
	if os != "" {
		if _, ok := e.Tags["os"]; !ok {
			e.Tags["os"] = os
		}
	}
}

// extractItemsFromEnvelope walks a Sentry envelope and pulls out:
//   - the first item with type=event (returned as errPayload + foundErr=true);
//   - every item with type=transaction whose op==http.server (returned as txs).
//
// Format:
//
//	{...envelope-header...}\n
//	{"type":"event","length":N,...}\n
//	<N bytes of body>\n
//	(optionally repeat: itemHeader\nitemBody\n)
//
// "length" is optional; when missing, the body runs until the next newline.
func extractItemsFromEnvelope(body []byte) (errPayload sentryStorePayload, foundErr bool, txs []sentryTxPayload, err error) {
	r := bufio.NewReader(bytes.NewReader(body))

	// Skip the envelope header line.
	if _, e := r.ReadBytes('\n'); e != nil && e != io.EOF {
		return errPayload, false, nil, fmt.Errorf("read envelope header: %w", e)
	}

	for {
		headerLine, e := r.ReadBytes('\n')
		if len(headerLine) == 0 && e == io.EOF {
			return errPayload, foundErr, txs, nil
		}
		if e != nil && e != io.EOF {
			return errPayload, false, nil, fmt.Errorf("read item header: %w", e)
		}
		headerLine = bytes.TrimRight(headerLine, "\r\n")
		if len(headerLine) == 0 {
			continue
		}
		var hdr struct {
			Type   string `json:"type"`
			Length int    `json:"length"`
		}
		if e := json.Unmarshal(headerLine, &hdr); e != nil {
			return errPayload, false, nil, fmt.Errorf("parse item header %q: %w", string(headerLine), e)
		}

		var itemBody []byte
		if hdr.Length > 0 {
			// The declared length sizes the allocation below, so it must be
			// bounded first: an item body cannot exceed the whole envelope,
			// which readTokenBody already capped (1 MiB public, 10 MiB
			// server). Without this check a ~50-byte request declaring
			// "length":<huge> makes the runtime allocate that many bytes and
			// the process is OOM-killed — reachable via the public key that
			// ships in every page's HTML.
			if hdr.Length > len(body) {
				return errPayload, false, nil, fmt.Errorf("item length %d exceeds envelope size %d", hdr.Length, len(body))
			}
			itemBody = make([]byte, hdr.Length)
			if _, e := io.ReadFull(r, itemBody); e != nil {
				return errPayload, false, nil, fmt.Errorf("read item body (len=%d): %w", hdr.Length, e)
			}
			_, _ = r.ReadByte()
		} else {
			itemBody, e = r.ReadBytes('\n')
			if e != nil && e != io.EOF {
				return errPayload, false, nil, fmt.Errorf("read item body: %w", e)
			}
			itemBody = bytes.TrimRight(itemBody, "\r\n")
		}

		switch hdr.Type {
		case "event":
			if foundErr {
				continue // already captured the first one
			}
			var p sentryStorePayload
			if e := json.Unmarshal(itemBody, &p); e != nil {
				return errPayload, false, nil, fmt.Errorf("parse event item: %w", e)
			}
			errPayload = p
			foundErr = true
		case "transaction":
			var tp sentryTxPayload
			if e := json.Unmarshal(itemBody, &tp); e != nil {
				return errPayload, false, nil, fmt.Errorf("parse transaction item: %w", e)
			}
			if tp.Contexts.Trace.Op != "http.server" {
				continue
			}
			txs = append(txs, tp)
		}
	}
}

// parseSentryKey extracts sentry_key from headers like:
//
//	"Sentry sentry_version=7, sentry_key=abc, sentry_client=x/1"
func parseSentryKey(h string) string {
	if h == "" {
		return ""
	}
	h = strings.TrimPrefix(h, "Sentry ")
	for _, part := range strings.Split(h, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] == "sentry_key" {
			return strings.TrimSpace(kv[1])
		}
	}
	return ""
}

// --- Sentry store/event payload parsing ---

type sentryStorePayload struct {
	EventID     string                    `json:"event_id"`
	Timestamp   any                       `json:"timestamp"` // string (RFC3339) or float (unix ts) — SDK varies
	Level       string                    `json:"level"`
	Platform    string                    `json:"platform"`
	Message     sentryMessage             `json:"message"`
	Logger      string                    `json:"logger"`
	LogEntry    *sentryLogEntry           `json:"logentry"`
	ServerName  string                    `json:"server_name"`
	Environment string                    `json:"environment"`
	Release     string                    `json:"release"`
	RawTags     json.RawMessage           `json:"tags"`
	Extra       map[string]any            `json:"extra"`
	Exception   sentryExceptionWrapper    `json:"exception"`
	Request     *sentryRequest            `json:"request"`
	User        *sentryUser               `json:"user"`
	Breadcrumbs *sentryBreadcrumbs        `json:"breadcrumbs"`
	Contexts    map[string]map[string]any `json:"contexts"`
}

// sentryMessage decodes the Sentry protocol's top-level `message`, which the
// spec allows as a plain string or as `{"message", "formatted", "params"}`
// (the same shape as `logentry`). Template is the format string, Formatted
// the rendered text; the string form fills Formatted only.
type sentryMessage struct {
	Formatted string
	Template  string
}

func (m *sentryMessage) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if trimmed[0] == '"' {
		return json.Unmarshal(trimmed, &m.Formatted)
	}
	var obj sentryLogEntry
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	m.Formatted = firstNonEmpty(obj.Formatted, obj.Message)
	m.Template = obj.Message
	return nil
}

// sentryLogEntry is the `logentry` interface: what the Python SDK's logging
// integration sends for logger.error() without an exception. Message is the
// format string, Formatted the rendered text.
type sentryLogEntry struct {
	Message   string `json:"message"`
	Formatted string `json:"formatted"`
}

// sentryExceptionWrapper decodes the Sentry protocol's `exception` field,
// which the spec allows as either `{"values": [...]}` (Python, Node, Ruby)
// or a bare `[...]` (sentry-go: `Exception []Exception` marshals with no
// wrapper object — github.com/getsentry/sentry-go's Event.Exception field).
// Both shapes decode into the same .Values.
type sentryExceptionWrapper struct {
	Values []sentryException
}

func (w *sentryExceptionWrapper) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		return nil
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return json.Unmarshal(trimmed, &w.Values)
	}
	var wrapped struct {
		Values []sentryException `json:"values"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return err
	}
	w.Values = wrapped.Values
	return nil
}

type sentryException struct {
	Type       string      `json:"type"`
	Value      string      `json:"value"`
	Stacktrace sentryStack `json:"stacktrace"`
}

type sentryStack struct {
	Frames []sentryFrame `json:"frames"`
}

type sentryFrame struct {
	Function    string         `json:"function"`
	Module      string         `json:"module"`
	Filename    string         `json:"filename"`
	AbsPath     string         `json:"abs_path"`
	Lineno      int            `json:"lineno"`
	Colno       int            `json:"colno"`
	ContextLine string         `json:"context_line"`
	PreContext  []string       `json:"pre_context"`
	PostContext []string       `json:"post_context"`
	InApp       bool           `json:"in_app"`
	Vars        map[string]any `json:"vars"`
}

type sentryRequest struct {
	URL         string            `json:"url"`
	Method      string            `json:"method"`
	QueryString string            `json:"query_string"`
	Headers     map[string]string `json:"headers"`
	Cookies     sentryCookies     `json:"cookies"`
	Data        any               `json:"data"`
}

// sentryCookies decodes the Sentry protocol's request.cookies, which SDKs
// send as a raw Cookie header string or, with send_default_pii on (Python,
// Node), as an object or a list of [name, value] pairs. Every shape becomes
// one "k=v; k2=v2" string, keys sorted for the object form; Shield then
// replaces it whole. Any other shape is dropped rather than failing the
// whole event.
type sentryCookies string

func (c *sentryCookies) UnmarshalJSON(data []byte) error {
	var str string
	if json.Unmarshal(data, &str) == nil {
		*c = sentryCookies(str)
		return nil
	}
	var obj map[string]any
	if json.Unmarshal(data, &obj) == nil && obj != nil {
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, k+"="+cookieValue(obj[k]))
		}
		*c = sentryCookies(strings.Join(pairs, "; "))
		return nil
	}
	var list [][]any
	if json.Unmarshal(data, &list) == nil {
		pairs := make([]string, 0, len(list))
		for _, kv := range list {
			if len(kv) == 2 {
				pairs = append(pairs, cookieValue(kv[0])+"="+cookieValue(kv[1]))
			}
		}
		*c = sentryCookies(strings.Join(pairs, "; "))
		return nil
	}
	*c = ""
	return nil
}

func cookieValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

type sentryUser struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Username  string `json:"username"`
	IPAddress string `json:"ip_address"`
}

type sentryBreadcrumbs struct {
	Values []sentryBreadcrumb `json:"values"`
}

type sentryBreadcrumb struct {
	Timestamp any            `json:"timestamp"` // string or float
	Type      string         `json:"type"`
	Category  string         `json:"category"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Data      map[string]any `json:"data"`
}

// toErrorEvent is the only way ingest turns a Sentry payload into an error
// event: it parses, then shields, so every caller gets an event with no
// credentials left before it is grouped, stored or published.
func (p sentryStorePayload) toErrorEvent(orgID domain.OrgID, projectID domain.ProjectID) *domain.ErrorEvent {
	e := p.parseErrorEvent(orgID, projectID)
	privacy.ShieldErrorEvent(e)
	return e
}

// parseErrorEvent maps the payload onto a domain event, unshielded. Only
// toErrorEvent and tests may call it.
func (p sentryStorePayload) parseErrorEvent(orgID domain.OrgID, projectID domain.ProjectID) *domain.ErrorEvent {
	var tags map[string]string
	if len(p.RawTags) > 0 {
		if err := json.Unmarshal(p.RawTags, &tags); err != nil {
			var pairs [][2]string
			if json.Unmarshal(p.RawTags, &pairs) == nil {
				tags = map[string]string{}
				for _, kv := range pairs {
					tags[kv[0]] = kv[1]
				}
			}
		}
	}

	// Browser SDKs put what a responder asks first ("which browser? which
	// OS?") in contexts. Folding the two into tags needs no schema change
	// and shows up wherever tags do (token-model spec, D10).
	for _, k := range []string{"browser", "os"} {
		c := p.Contexts[k]
		name, _ := c["name"].(string)
		if name == "" {
			continue
		}
		if tags == nil {
			tags = map[string]string{}
		}
		if version, _ := c["version"].(string); version != "" {
			tags[k] = name + " " + version
		} else {
			tags[k] = name
		}
	}

	ts := parseSentryTimestamp(p.Timestamp)

	// If EventID is empty (envelope items sometimes omit it because it's in
	// the envelope header), fall back to a generated UUID so idempotency keys
	// remain unique.
	eventID := p.EventID
	if eventID == "" {
		eventID = generateEventID()
	}

	message, template := p.Message.Formatted, p.Message.Template
	if message == "" && p.LogEntry != nil {
		// logger.error() without an exception: the SDK's logging integration
		// sends no top-level message, only logentry (spec 2026-09-16, D4).
		message = firstNonEmpty(p.LogEntry.Formatted, p.LogEntry.Message)
		template = p.LogEntry.Message
	}

	e := &domain.ErrorEvent{
		ID:              eventID,
		OrgID:           orgID,
		ProjectID:       projectID,
		Timestamp:       ts,
		Level:           firstNonEmpty(p.Level, "error"),
		Platform:        p.Platform,
		Message:         message,
		MessageTemplate: template,
		Logger:          p.Logger,
		Tags:            tags,
		Extra:           p.Extra,
		Release:         p.Release,
		Environment:     p.Environment,
		ServerName:      p.ServerName,
	}
	if n := len(p.Exception.Values); n > 0 {
		// The Sentry protocol orders a chained exception's values oldest
		// cause first, most-recent (the one actually passed to the SDK's
		// capture call, and the one carrying the stacktrace) last. A single
		// exception is both, so this is a no-op for Python/Node/Ruby, which
		// never send more than one; it matters for sentry-go, which reports
		// an unwrapped error chain as multiple values (e.g. *fs.PathError
		// wrapping syscall.Errno). Picking the last value over the first is a
		// deliberate grouping change, accepted pre-release: group by the
		// exception that was actually raised, not its root cause.
		v := p.Exception.Values[n-1]
		e.ExcType = v.Type
		e.ExcValue = v.Value
		for _, f := range v.Stacktrace.Frames {
			e.StackTrace = append(e.StackTrace, domain.StackFrame{
				Function:    f.Function,
				Module:      f.Module,
				Filename:    f.Filename,
				AbsPath:     f.AbsPath,
				Lineno:      f.Lineno,
				Colno:       f.Colno,
				ContextLine: f.ContextLine,
				PreContext:  f.PreContext,
				PostContext: f.PostContext,
				InApp:       f.InApp,
				Vars:        f.Vars,
			})
		}
	}
	if p.Request != nil {
		e.Request = &domain.RequestContext{
			URL:         p.Request.URL,
			Method:      p.Request.Method,
			QueryString: p.Request.QueryString,
			Headers:     p.Request.Headers,
			Cookies:     string(p.Request.Cookies),
			Data:        p.Request.Data,
		}
	}
	if p.User != nil {
		e.User = &domain.UserContext{
			ID:        p.User.ID,
			Email:     p.User.Email,
			Username:  p.User.Username,
			IPAddress: p.User.IPAddress,
		}
	}
	if p.Breadcrumbs != nil {
		for _, b := range p.Breadcrumbs.Values {
			e.Breadcrumbs = append(e.Breadcrumbs, domain.Breadcrumb{
				Timestamp: parseSentryTimestamp(b.Timestamp),
				Type:      b.Type,
				Category:  b.Category,
				Level:     b.Level,
				Message:   b.Message,
				Data:      b.Data,
			})
		}
	}
	return e
}

// parseSentryTimestamp accepts either an RFC3339 string or a float seconds-since-epoch.
func parseSentryTimestamp(v any) time.Time {
	switch x := v.(type) {
	case string:
		if t, err := time.Parse(time.RFC3339Nano, x); err == nil {
			return t
		}
		if t, err := time.Parse(time.RFC3339, x); err == nil {
			return t
		}
	case float64:
		sec, frac := int64(x), x-float64(int64(x))
		return time.Unix(sec, int64(frac*1e9)).UTC()
	}
	return time.Now().UTC()
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// generateEventID returns a 32-char hex string mimicking Sentry's event_id format.
func generateEventID() string {
	// Lazy 32-hex generator: 16 random bytes via crypto/rand.
	var b [16]byte
	_, _ = randReadFunc(b[:])
	const hex = "0123456789abcdef"
	out := make([]byte, 32)
	for i, x := range b {
		out[i*2] = hex[x>>4]
		out[i*2+1] = hex[x&0x0f]
	}
	return string(out)
}

// randReadFunc is var so it can be stubbed by tests if needed.
var randReadFunc = func(b []byte) (int, error) {
	return cryptoRandReader.Read(b)
}

// --- Sentry transaction payload parsing ---

type sentryTxPayload struct {
	EventID        string `json:"event_id"`
	Transaction    string `json:"transaction"`
	StartTimestamp any    `json:"start_timestamp"` // string (RFC3339) OR float (unix ts) — SDK varies
	Timestamp      any    `json:"timestamp"`
	Type           string `json:"type"` // == "transaction"
	Contexts       struct {
		Trace struct {
			Op string `json:"op"`
		} `json:"trace"`
		Response struct {
			StatusCode int `json:"status_code"`
		} `json:"response"`
	} `json:"contexts"`
	Request struct {
		Method string `json:"method"`
	} `json:"request"`
}

// toTransactionEvent parses the payload and shields the transaction name,
// which is a route or URL and may carry a query string.
func (p sentryTxPayload) toTransactionEvent(orgID domain.OrgID, projectID domain.ProjectID) *domain.TransactionEvent {
	tx := p.parseTransactionEvent(orgID, projectID)
	tx.Name = privacy.ShieldString(tx.Name)
	return tx
}

// parseTransactionEvent maps the payload onto a domain transaction,
// unshielded. Only toTransactionEvent and tests may call it.
func (p sentryTxPayload) parseTransactionEvent(orgID domain.OrgID, projectID domain.ProjectID) *domain.TransactionEvent {
	start := parseSentryTimestamp(p.StartTimestamp)
	end := parseSentryTimestamp(p.Timestamp)
	durMs := end.Sub(start).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}
	id := p.EventID
	if id == "" {
		id = generateEventID()
	}
	status := p.Contexts.Response.StatusCode
	var errs int64
	if status >= 400 {
		errs = 1
	}
	return &domain.TransactionEvent{
		ID:         id,
		OrgID:      orgID,
		ProjectID:  projectID,
		Name:       p.Transaction,
		Method:     p.Request.Method,
		StatusCode: status,
		DurationMs: durMs,
		Hits:       1,
		Errors:     errs,
		Timestamp:  end.UTC(),
	}
}
