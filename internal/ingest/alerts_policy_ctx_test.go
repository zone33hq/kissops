// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// A cancelled or timed-out policy lookup tells us nothing about which policy
// the alert belongs to. Falling back to the org default there routes the page
// to whoever the default names — the wrong person, silently. The handler must
// refuse and let the client retry instead.
//
// This is not hypothetical: the deployed instance logged exactly this every
// day for the ~2 minutes the unchunked retention prune held the single SQLite
// connection.
func TestAlertsHandler_ContextErrorDoesNotFallBackToDefaultPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"cancelled", context.Canceled},
		{"deadline exceeded", context.DeadlineExceeded},
		{"wrapped", errors.New("resolve policy: " + context.Canceled.Error())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := &fakeRoutingMeta{
				key:              &domain.RoutingKey{Token: "rk_secret", OrgID: "o1", ProjectID: "p1"},
				resolvePolicyErr: tc.err,
			}
			// The "wrapped" case is a plain error whose text merely mentions
			// cancellation: errors.Is must NOT match it, so it keeps the
			// legitimate default-policy fallback.
			wantStatus := http.StatusServiceUnavailable
			wantOpens := 0
			if !errors.Is(tc.err, context.Canceled) && !errors.Is(tc.err, context.DeadlineExceeded) {
				wantStatus = http.StatusAccepted
				wantOpens = 1
			}

			h := NewAlertsHandler(meta)
			body := `{"event_action":"trigger","dedup_key":"db-master","title":"DB master down","severity":"critical"}`
			req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer rk_secret")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if w.Code != wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, wantStatus)
			}
			if got := len(meta.opens); got != wantOpens {
				t.Fatalf("opened %d alerts, want %d — a misrouted alert is worse than a retried one", got, wantOpens)
			}
		})
	}
}

// The non-context failure path is the honest "this key has no policy" case and
// must keep falling back to the org default, exactly as before.
func TestAlertsHandler_NonContextErrorStillFallsBackToDefaultPolicy(t *testing.T) {
	meta := &fakeRoutingMeta{
		key:              &domain.RoutingKey{Token: "rk_secret", OrgID: "o1", ProjectID: "p1"},
		resolvePolicyErr: domain.ErrNotFound,
	}
	h := NewAlertsHandler(meta)
	body := `{"event_action":"trigger","dedup_key":"db-master","title":"DB master down"}`
	req := httptest.NewRequest("POST", "/v1/alerts", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer rk_secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusAccepted)
	}
	if len(meta.opens) != 1 {
		t.Fatalf("opened %d alerts, want 1", len(meta.opens))
	}
	if got := meta.opens[0].PolicyID; got != "ep_default" {
		t.Fatalf("PolicyID = %q, want ep_default", got)
	}
}
