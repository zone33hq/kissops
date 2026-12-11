// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type recordingAuditWriter struct{ rows []domain.AgentAuditRow }

func (w *recordingAuditWriter) Write(ctx context.Context, row domain.AgentAuditRow) error {
	if org, ok := tenant.From(ctx); !ok || org != row.OrgID {
		return io.ErrUnexpectedEOF // an unscoped write would be refused under RLS
	}
	w.rows = append(w.rows, row)
	return nil
}

// auditChain is the production order: audit, then key auth, then the route.
func auditChain(w AuditWriter, store AgentKeyStore, limiter *AgentLimiter, h http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/agent/logs", NewAgentAudit(w, time.Now).Middleware(AgentKeyMiddleware(store, limiter, time.Now)(h)))
	return mux
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAgentAuditRecordsInputAndExactOutput(t *testing.T) {
	w := &recordingAuditWriter{}
	store := newFakeAgentStore(domain.AgentPrivacyPseudonymize, domain.RoleViewer, nil)
	body := `{"logs":["login for ‹email:0123456789›"]}`
	h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), func(w http.ResponseWriter, r *http.Request) {
		SetAgentAuditProject(r.Context(), "p_a")
		SetAgentAuditRows(r.Context(), 1)
		WriteAgentJSON(w, http.StatusOK, []byte(body))
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs?q=Bearer+abcDEF"+"123456789xyz&q2=alice@example.com", nil)
	req.Header.Set("Authorization", "Bearer "+testAgentToken)
	req.Header.Set("X-KissOPS-Tool", "kissops_logs_search")
	req.Header.Set("X-KissOPS-Client", "claude-code/2.1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if len(w.rows) != 1 {
		t.Fatalf("%d audit rows, want 1", len(w.rows))
	}
	row := w.rows[0]
	if row.Route != "GET /api/v1/agent/logs" || row.Method != "GET" || row.Status != 200 || row.ProjectID != "p_a" ||
		row.RowCount != 1 || row.KeyID != "agk_1" || row.OwnerUserID != "u_1" || row.Tool != "kissops_logs_search" || row.Client != "claude-code/2.1" {
		t.Errorf("row = %+v", row)
	}
	sum := sha256.Sum256(rec.Body.Bytes())
	if row.OutputSHA256 != hex.EncodeToString(sum[:]) || row.OutputBytes != int64(rec.Body.Len()) || row.OutputTruncated {
		t.Errorf("output hash/bytes/truncated = %s/%d/%v", row.OutputSHA256, row.OutputBytes, row.OutputTruncated)
	}
	if got := gunzip(t, row.OutputGz); !bytes.Equal(got, rec.Body.Bytes()) {
		t.Errorf("stored output %q != sent body %q", got, rec.Body.Bytes())
	}
	if strings.Contains(row.InputJSON, "abcDEF123456789xyz") || !strings.Contains(row.InputJSON, "[Filtered]") {
		t.Errorf("input kept a bearer token: %s", row.InputJSON)
	}
	if strings.Contains(row.InputJSON, "alice@example.com") || !strings.Contains(row.InputJSON, "‹email:") {
		t.Errorf("input kept an email: %s", row.InputJSON)
	}
}

// TestAgentAuditStoresValidUTF8 is I1: Postgres TEXT refuses invalid UTF-8,
// so a header carrying \xff, or a clip landing inside a multibyte rune, made
// the insert fail and the call went unaudited. Every request-supplied string
// in the row must be valid UTF-8 and within its cap.
func TestAgentAuditStoresValidUTF8(t *testing.T) {
	for _, privacy := range []domain.AgentPrivacy{domain.AgentPrivacyPseudonymize, domain.AgentPrivacyRaw} {
		w := &recordingAuditWriter{}
		store := newFakeAgentStore(privacy, domain.RoleAdmin, nil)
		h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), func(w http.ResponseWriter, _ *http.Request) {
			WriteAgentJSON(w, http.StatusOK, []byte(`{}`))
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs?q=caf%C3%A9%FF&k%FF=v", nil)
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		req.Header.Set("X-KissOPS-Tool", "kissops_whoami\xff")
		req.Header.Set("X-KissOPS-Client", strings.Repeat("a", 199)+"é")
		h.ServeHTTP(httptest.NewRecorder(), req)
		if len(w.rows) != 1 {
			t.Fatalf("%s: %d rows, want 1", privacy, len(w.rows))
		}
		row := w.rows[0]
		for name, v := range map[string]string{"tool": row.Tool, "client": row.Client, "input": row.InputJSON, "method": row.Method, "route": row.Route} {
			if !utf8.ValidString(v) {
				t.Errorf("%s: %s is not valid UTF-8: %q", privacy, name, v)
			}
		}
		if row.Tool != "kissops_whoami" {
			t.Errorf("%s: tool = %q, want the invalid byte dropped", privacy, row.Tool)
		}
		if row.Client != strings.Repeat("a", 199) {
			t.Errorf("%s: client = %q (%d bytes), want the clip on the rune boundary", privacy, row.Client, len(row.Client))
		}
		if !strings.Contains(row.InputJSON, `"café"`) {
			t.Errorf("%s: input = %s, want the valid part of q kept", privacy, row.InputJSON)
		}
	}
}

// TestAgentAuditRecordsPathValues: a group key or an alert id is part of what
// the agent asked for, so input_json keeps it, through Shield and Lens and as
// valid UTF-8 like every other input.
func TestAgentAuditRecordsPathValues(t *testing.T) {
	w := &recordingAuditWriter{}
	store := newFakeAgentStore(domain.AgentPrivacyPseudonymize, domain.RoleViewer, nil)
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/agent/groups/{group_key}", NewAgentAudit(w, time.Now).Middleware(
		AgentKeyMiddleware(store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), time.Now)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			WriteAgentJSON(w, http.StatusNotFound, []byte(`{"error":"not_found","message":"group not found"}`))
		}))))
	for _, key := range []string{"gk_0123abcd", "alice@example.com%FF"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/groups/"+key+"?events=5", nil)
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}
	if len(w.rows) != 2 {
		t.Fatalf("%d audit rows, want 2", len(w.rows))
	}
	if in := w.rows[0].InputJSON; in != `{"path":{"group_key":"gk_0123abcd"},"query":{"events":["5"]}}` {
		t.Errorf("input = %s, want the group key under path beside the query", in)
	}
	if in := w.rows[1].InputJSON; !utf8.ValidString(in) || strings.Contains(in, "alice@") || strings.Contains(in, `�`) || !strings.Contains(in, `"group_key":"‹email:`) {
		t.Errorf("input = %s, want the group key tokenized and valid UTF-8", in)
	}
}

func TestAgentAuditTruncatesLargeOutput(t *testing.T) {
	w := &recordingAuditWriter{}
	store := newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, nil)
	big := []byte(`"` + strings.Repeat("x", AgentAuditOutputCap+1000) + `"`)
	h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), func(w http.ResponseWriter, _ *http.Request) {
		WriteAgentJSON(w, http.StatusOK, big)
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs", nil)
	req.Header.Set("Authorization", "Bearer "+testAgentToken)
	h.ServeHTTP(httptest.NewRecorder(), req)
	row := w.rows[0]
	sum := sha256.Sum256(big)
	if !row.OutputTruncated || row.OutputBytes != int64(len(big)) || row.OutputSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("truncated=%v bytes=%d; want true and %d with the full-body hash", row.OutputTruncated, row.OutputBytes, len(big))
	}
	if got := gunzip(t, row.OutputGz); len(got) != AgentAuditOutputCap || !bytes.Equal(got, big[:AgentAuditOutputCap]) {
		t.Errorf("kept %d bytes, want the first %d", len(got), AgentAuditOutputCap)
	}
}

func TestAgentAuditSkipsUnknownKeysAndCoalesces429(t *testing.T) {
	w := &recordingAuditWriter{}
	store := newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, nil)
	h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, 2), func(w http.ResponseWriter, _ *http.Request) {
		WriteAgentJSON(w, http.StatusOK, []byte(`{}`))
	})
	call := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if call("kagt_"+"TESTONLY999999999999999999999999") != http.StatusUnauthorized || len(w.rows) != 0 {
		t.Fatalf("an unknown key must get 401 and no row; rows=%d", len(w.rows))
	}
	var limited int
	for i := 0; i < 12; i++ {
		if call(testAgentToken) == http.StatusTooManyRequests {
			limited++
		}
	}
	var ok, tooMany int
	for _, r := range w.rows {
		switch r.Status {
		case http.StatusOK:
			ok++
		case http.StatusTooManyRequests:
			tooMany++
			if r.OutputGz != nil || r.InputJSON != "{}" {
				t.Errorf("a 429 row carries a body or input: %+v", r)
			}
		}
	}
	if limited < 5 || ok != 2 || tooMany != 1 {
		t.Fatalf("limited=%d ok=%d 429 rows=%d; want ≥5 limited, 2 ok rows, 1 coalesced 429 row", limited, ok, tooMany)
	}
}

// TestAgentAuditBlanksInputWhenLensUnavailable covers M2: call.agent is only
// set once AgentKeyMiddleware finishes building scope and Lens, so a request
// that never gets that far (a 500 loading the privacy secret, or a 429 before
// scope is even computed) must not fall back to unlensed input for a key
// whose privacy is not raw.
func TestAgentAuditBlanksInputWhenLensUnavailable(t *testing.T) {
	t.Run("500 on secret load", func(t *testing.T) {
		w := &recordingAuditWriter{}
		store := newFakeAgentStore(domain.AgentPrivacyPseudonymize, domain.RoleViewer, nil).FailSecret(errors.New("boom"))
		h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), func(http.ResponseWriter, *http.Request) {
			t.Fatal("handler must not run when the privacy secret fails to load")
		})
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs?q=alice@example.com", nil)
		req.Header.Set("Authorization", "Bearer "+testAgentToken)
		req.Header.Set("X-KissOPS-Tool", "kissops_logs_search")
		req.Header.Set("X-KissOPS-Client", "claude-code/2.1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status %d, want 500", rec.Code)
		}
		if len(w.rows) != 1 {
			t.Fatalf("%d audit rows, want 1", len(w.rows))
		}
		if row := w.rows[0]; row.InputJSON != "{}" || row.Client != "" || row.Tool != "" {
			t.Errorf("no lens for a pseudonymized key: row = %+v, want blank input/client/tool", row)
		}
	})

	t.Run("429 before scope is built", func(t *testing.T) {
		w := &recordingAuditWriter{}
		store := newFakeAgentStore(domain.AgentPrivacyPseudonymize, domain.RoleViewer, nil)
		h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, 1), func(w http.ResponseWriter, _ *http.Request) {
			WriteAgentJSON(w, http.StatusOK, []byte(`{}`))
		})
		call := func() int {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs", nil)
			req.Header.Set("Authorization", "Bearer "+testAgentToken)
			req.Header.Set("X-KissOPS-Client", "claude-code/2.1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Code
		}
		if call() != http.StatusOK {
			t.Fatal("first call (within burst) should succeed")
		}
		if call() != http.StatusTooManyRequests {
			t.Fatal("second rapid call must be rate limited (burst 1)")
		}
		var row *domain.AgentAuditRow
		for i := range w.rows {
			if w.rows[i].Status == http.StatusTooManyRequests {
				row = &w.rows[i]
			}
		}
		if row == nil {
			t.Fatalf("no 429 audit row among %d rows", len(w.rows))
		}
		if row.InputJSON != "{}" || row.Client != "" || row.Tool != "" {
			t.Errorf("no lens for a pseudonymized key's 429 row: row = %+v, want blank input/client/tool", *row)
		}
	})
}

// TestAgentAuditRecordsEffectivePrivacy pins the activity page's privacy
// badge: the row says what the call's output actually was, which for a raw
// key depends on its owner's role at call time.
func TestAgentAuditRecordsEffectivePrivacy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		grant domain.AgentPrivacy
		role  string
		want  string
	}{
		{"pseudonymized key", domain.AgentPrivacyPseudonymize, domain.RoleOwner, "pseudonymize"},
		{"raw key of an admin", domain.AgentPrivacyRaw, domain.RoleAdmin, "raw"},
		{"raw key whose owner is now a responder", domain.AgentPrivacyRaw, domain.RoleResponder, "pseudonymize"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &recordingAuditWriter{}
			store := newFakeAgentStore(tc.grant, tc.role, nil)
			h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, AgentRateBurst), func(w http.ResponseWriter, _ *http.Request) {
				WriteAgentJSON(w, http.StatusOK, []byte(`{}`))
			})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs", nil)
			req.Header.Set("Authorization", "Bearer "+testAgentToken)
			h.ServeHTTP(httptest.NewRecorder(), req)
			if len(w.rows) != 1 || w.rows[0].Privacy != tc.want {
				t.Fatalf("rows = %+v, want one row with privacy %q", w.rows, tc.want)
			}
		})
	}

	t.Run("429 row of a raw admin key", func(t *testing.T) {
		w := &recordingAuditWriter{}
		store := newFakeAgentStore(domain.AgentPrivacyRaw, domain.RoleAdmin, nil)
		h := auditChain(w, store, NewAgentLimiter(AgentRatePerMinute, 1), func(w http.ResponseWriter, _ *http.Request) {
			WriteAgentJSON(w, http.StatusOK, []byte(`{}`))
		})
		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/logs", nil)
			req.Header.Set("Authorization", "Bearer "+testAgentToken)
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		for _, row := range w.rows {
			if row.Status == http.StatusTooManyRequests && row.Privacy != "raw" {
				t.Fatalf("429 row privacy = %q, want raw", row.Privacy)
			}
		}
	})
}

func TestAgentAuditCoalesceCarriesTheCount(t *testing.T) {
	a := NewAgentAudit(&recordingAuditWriter{}, time.Now)
	t0 := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	if n, ok := a.coalesce("k", t0); !ok || n != 1 {
		t.Fatalf("first 429: n=%d ok=%v", n, ok)
	}
	for i := 1; i <= 3; i++ {
		if _, ok := a.coalesce("k", t0.Add(time.Duration(i)*time.Second)); ok {
			t.Fatal("a 429 inside the minute got a row")
		}
	}
	if n, ok := a.coalesce("k", t0.Add(61*time.Second)); !ok || n != 4 {
		t.Fatalf("next minute: n=%d ok=%v; want 4 (itself + 3 suppressed)", n, ok)
	}
}
