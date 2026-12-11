// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// AgentAuditOutputCap is how much of a response body an audit row keeps,
// before gzip. output_sha256 always covers the whole body.
const AgentAuditOutputCap = 256 << 10

// agentAuditBodyCap bounds the request body copied into input_json.
const agentAuditBodyCap = 64 << 10

// AuditWriter is the only way a row reaches agent_audit. The enterprise
// tamper-evidence chain and audit export wrap it.
type AuditWriter interface {
	Write(ctx context.Context, row domain.AgentAuditRow) error
}

// AgentAuditStore is what StoreAuditWriter needs.
type AgentAuditStore interface {
	InsertAgentAudit(ctx context.Context, row *domain.AgentAuditRow) error
}

// StoreAuditWriter is the v1 AuditWriter: a plain insert.
type StoreAuditWriter struct{ Store AgentAuditStore }

// Write inserts row.
func (s StoreAuditWriter) Write(ctx context.Context, row domain.AgentAuditRow) error {
	return s.Store.InsertAgentAudit(ctx, &row)
}

// AgentAudit records one agent_audit row per call to /api/v1/agent/* made
// with a known key: the route, the input after Shield and the key's Lens,
// and the exact response body. A request that never resolved a key (no
// token, unknown, expired or revoked) has no principal and is not recorded.
// 429s are coalesced to at most one row per key per minute.
type AgentAudit struct {
	w   AuditWriter
	now func() time.Time

	mu      sync.Mutex
	limited map[domain.AgentKeyID]*rateLimitedWindow
}

type rateLimitedWindow struct {
	start      time.Time
	suppressed int
}

// NewAgentAudit returns the audit middleware writing through w.
func NewAgentAudit(w AuditWriter, now func() time.Time) *AgentAudit {
	return &AgentAudit{w: w, now: now, limited: map[domain.AgentKeyID]*rateLimitedWindow{}}
}

// Middleware wraps an agent route. It must sit outside AgentKeyMiddleware so
// it sees 401s from inside, 403s, 404s and 429s as well as successes.
func (a *AgentAudit) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := a.now()
		var body []byte
		if r.Body != nil && r.Body != http.NoBody {
			body, _ = io.ReadAll(io.LimitReader(r.Body, agentAuditBodyCap))
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		}
		call := &agentCall{}
		rec := &auditRecorder{ResponseWriter: w, status: http.StatusOK, sum: sha256.New()}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), agentCtxCall, call)))
		if call.principal == nil {
			return
		}
		// The body is complete and carries its Content-Length: hand it to the
		// client before spending time on the insert.
		_ = http.NewResponseController(w).Flush()

		row, ok := a.row(r, call, rec, start, body)
		if !ok {
			return
		}
		ctx := tenant.With(context.WithoutCancel(r.Context()), call.principal.Key.OrgID)
		if err := a.w.Write(ctx, row); err != nil {
			slog.Error("agent audit: write failed", "agent_key", row.KeyID, "route", row.Route, "err", err)
		}
	})
}

func (a *AgentAudit) row(r *http.Request, c *agentCall, rec *auditRecorder, start time.Time, body []byte) (domain.AgentAuditRow, bool) {
	var lens *privacy.Lens
	lensResolved := c.agent != nil
	if lensResolved {
		lens = c.agent.Lens
	}
	p := c.principal
	// A Lens is missing either because the key is raw (by design: no Lens is
	// ever built for one) or because AgentKeyMiddleware returned before it
	// finished building scope — a 500 loading the privacy secret, or a 429
	// whose rate check runs before the scope/Lens step. EffectiveScope is a
	// pure function of the principal already in hand, so it is safe to
	// recompute here to tell those apart, and it fails closed the same way
	// AgentKeyMiddleware itself does for an unrecognized creator role
	// (Privacy defaults to pseudonymize, never raw): blank the row unless
	// the key is positively raw (M2).
	mode := effectiveAgentPrivacy(r.Context(), p)
	if lensResolved {
		mode = c.agent.Scope.Privacy
	}
	blank := !lensResolved && mode != domain.AgentPrivacyRaw
	row := domain.AgentAuditRow{
		ID:          "aud_" + auditID(),
		OrgID:       p.Key.OrgID,
		KeyID:       p.Key.ID,
		OwnerUserID: p.Key.CreatedBy,
		Timestamp:   start.UTC(),
		DurationMS:  a.now().Sub(start).Milliseconds(),
		Method:      clip(r.Method, 32),
		Route:       r.Pattern,
		ProjectID:   c.projectID,
		InputJSON:   "{}",
		RowCount:    c.rows,
		Status:      rec.status,
		Privacy:     string(mode),
	}
	if !blank {
		row.Client = clip(lens.String(privacy.ShieldString(validText(r.Header.Get("X-KissOPS-Client")))), 200)
		row.Tool = clip(lens.String(privacy.ShieldString(validText(r.Header.Get("X-KissOPS-Tool")))), 100)
	}
	if rec.status == http.StatusTooManyRequests {
		n, ok := a.coalesce(p.Key.ID, start)
		row.RowCount = n
		return row, ok
	}
	if !blank {
		row.InputJSON = auditInput(r, body, lens)
	}
	row.OutputBytes = rec.total
	row.OutputTruncated = rec.total > AgentAuditOutputCap
	row.OutputSHA256 = hex.EncodeToString(rec.sum.Sum(nil))
	row.OutputGz = gzipBytes(rec.kept)
	return row, true
}

// effectiveAgentPrivacy is domain.EffectiveScope's Privacy alone, so the
// audit path can decide whether a key that has no Lens yet is genuinely raw
// (safe to leave input unlensed) without needing an *AgentRequest.
func effectiveAgentPrivacy(ctx context.Context, p *domain.AgentPrincipal) domain.AgentPrivacy {
	return domain.EffectiveScope(p.Key, p.Creator, agentPolicy(ctx, p.Key.OrgID)).Privacy
}

// coalesce lets the first 429 of a key's minute through and counts the rest.
// The row it lets through carries, as its row count, itself plus the 429s
// suppressed since the previous one.
func (a *AgentAudit) coalesce(id domain.AgentKeyID, now time.Time) (int, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	win := a.limited[id]
	if win != nil && now.Sub(win.start) < time.Minute {
		win.suppressed++
		return 0, false
	}
	n := 1
	if win != nil {
		n += win.suppressed
	}
	a.limited[id] = &rateLimitedWindow{start: now}
	for k, v := range a.limited {
		if now.Sub(v.start) >= time.Hour {
			delete(a.limited, k)
		}
	}
	return n, true
}

// auditInput is the path values, query string and request body as JSON,
// through Shield and then the key's Lens: an agent can paste a token or an
// email into q or into a group key.
func auditInput(r *http.Request, body []byte, lens *privacy.Lens) string {
	in := map[string]any{}
	if path := auditPathValues(r); len(path) > 0 {
		in["path"] = path
	}
	if q := r.URL.Query(); len(q) > 0 {
		query := make(map[string]any, len(q))
		for k, vs := range q {
			vals := make([]any, len(vs))
			for i, v := range vs {
				vals[i] = validText(v)
			}
			query[validText(k)] = vals
		}
		in["query"] = query
	}
	if len(body) > 0 {
		var v any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&v); err == nil {
			in["body"] = v
		} else {
			in["body"] = validText(string(body))
		}
	}
	out, err := json.Marshal(lens.Value(privacy.ShieldValue(in)))
	if err != nil {
		return "{}"
	}
	return string(out)
}

// auditPathValues reads the wildcards of the route the request matched
// ({id}, {group_key}) and their values, as valid UTF-8.
func auditPathValues(r *http.Request) map[string]any {
	out := map[string]any{}
	for _, seg := range strings.Split(r.Pattern, "/") {
		name, ok := strings.CutPrefix(seg, "{")
		if !ok {
			continue
		}
		if name, ok = strings.CutSuffix(name, "}"); !ok {
			continue
		}
		name = strings.TrimSuffix(name, "...")
		if name == "" || name == "$" {
			continue
		}
		if v := r.PathValue(name); v != "" {
			out[name] = validText(v)
		}
	}
	return out
}

// auditRecorder passes the response through and keeps its status, its
// SHA-256, its length and its first AgentAuditOutputCap bytes.
type auditRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	total       int64
	kept        []byte
	sum         hash.Hash
}

func (r *auditRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status, r.wroteHeader = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *auditRecorder) Write(b []byte) (int, error) {
	r.wroteHeader = true
	r.sum.Write(b)
	r.total += int64(len(b))
	if room := AgentAuditOutputCap - len(r.kept); room > 0 {
		r.kept = append(r.kept, b[:min(room, len(b))]...)
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *auditRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// validText drops invalid UTF-8 from a request-supplied string. Postgres TEXT
// refuses it, and a refused insert is a call that leaves no audit row (I1).
func validText(s string) string { return strings.ToValidUTF8(s, "") }

// clip returns s as valid UTF-8 cut to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	s = validText(s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func auditID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
