// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/firehose"
)

func TestDefaultSinceIsOneHour(t *testing.T) {
	if got := defaultSince(""); got != "1h" {
		t.Fatalf("defaultSince(\"\") = %q, want 1h", got)
	}
	if got := defaultSince("24h"); got != "24h" {
		t.Fatalf("explicit since must pass through, got %q", got)
	}
}

// TestSinceLabel pins the empty-state copy helper: the selected label passes
// through unchanged inside the live buffer's one-hour horizon; anything wider
// collapses to "hour of live stream" since that's still all the buffer holds.
func TestSinceLabel(t *testing.T) {
	if got := sinceLabel("15m"); got != "15m" {
		t.Errorf("sinceLabel(15m) = %q, want 15m", got)
	}
	if got := sinceLabel("24h"); got != "hour of live stream" {
		t.Errorf("sinceLabel(24h) = %q, want %q", got, "hour of live stream")
	}
	// 7d/30d and custom windows search storage, so their labels stay exact.
	if got := sinceLabel("7d"); got != "7d" {
		t.Errorf("sinceLabel(7d) = %q, want 7d", got)
	}
	if got := sinceLabel("custom"); got != "selected window" {
		t.Errorf("sinceLabel(custom) = %q, want %q", got, "selected window")
	}
}

// TestLogsTailPollForwardsSelectedRange keeps the original regression (the
// poll URL must carry the selected window) and adds the cursor wiring: the
// cursor is no longer frozen into the hx-get URL, it lives in an input that
// hx-include sends and each response swaps out-of-band.
func TestLogsTailPollForwardsSelectedRange(t *testing.T) {
	tmpl := testTemplates(t)["logs_list"]
	data := map[string]any{
		"ProjectID":   "proj_1",
		"ProjectName": "Test Project",
		"Since":       "24h",
		"Q":           "",
		"Level":       "",
		"Category":    "",
		"LatestSeq":   uint64(7),
		"Rows":        nil,
		"Token":       "",
	}
	var buf strings.Builder
	if err := tmpl.ExecuteTemplate(&buf, "content", data); err != nil {
		t.Fatalf("execute content: %v", err)
	}
	html := buf.String()
	if !strings.Contains(html, `id="logs-tail"`) {
		t.Fatalf("logs-tail poll div not found in rendered content: %s", html)
	}
	start := strings.Index(html, `id="logs-cursor"`)
	if start < 0 {
		t.Fatalf("cursor input not rendered: %s", html)
	}
	snippet := html[start:min(start+600, len(html))]
	if !strings.Contains(snippet, "since=24h") {
		t.Errorf("logs-tail hx-get does not forward the selected range: %s", snippet)
	}
	if !strings.Contains(snippet, `hx-include="#logs-cursor"`) {
		t.Errorf("logs-tail does not include the cursor input: %s", snippet)
	}
	if strings.Contains(html, "since_ts=") {
		t.Errorf("stale frozen cursor still baked into the poll URL: %s", html)
	}
	if !strings.Contains(html, `value="7"`) {
		t.Errorf("cursor input not seeded from LatestSeq: %s", html)
	}
}

// tailPoll issues one /logs/tail request as a logged-in user, the way the
// 2s HTMX poll does.
func tailPoll(t *testing.T, h *LogsHandler, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "/logs/tail?project=proj_1&"+query, nil).
		WithContext(auth.WithUserForTest(context.Background(), "user_1"))
	rr := httptest.NewRecorder()
	h.Tail(rr, req)
	return rr
}

func newTailHandler(t *testing.T) (*LogsHandler, *firehose.Buffers) {
	t.Helper()
	fh := firehose.NewBuffers(10)
	return NewLogsHandler(nil, nil, fh, nil, testTemplates(t)), fh
}

// The core regression. Before the fix the poll cursor never advanced, so
// every 2s tick re-delivered the same rows and hx-swap="afterbegin" stacked
// them. Two consecutive polls, the second using the cursor the first handed
// back, must yield nothing.
func TestTailAdvancesCursorAcrossPolls(t *testing.T) {
	h, fh := newTailHandler(t)
	now := time.Now()
	fh.Push("proj_1", firehose.Event{Timestamp: now, Category: "app", Outcome: "routed", Level: "info", Raw: []byte("first")})
	fh.Push("proj_1", firehose.Event{Timestamp: now, Category: "app", Outcome: "routed", Level: "info", Raw: []byte("second")})

	rr := tailPoll(t, h, "since_seq=0")
	if rr.Code != 200 {
		t.Fatalf("first poll status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "first") || !strings.Contains(body, "second") {
		t.Fatalf("first poll missing rows: %s", body)
	}
	if !strings.Contains(body, `value="2"`) {
		t.Fatalf("first poll did not hand back the advanced cursor: %s", body)
	}

	rr2 := tailPoll(t, h, "since_seq=2")
	if rr2.Code != 204 {
		t.Fatalf("second poll status = %d, want 204 (nothing new); body: %s", rr2.Code, rr2.Body.String())
	}
	if rr2.Body.Len() != 0 {
		t.Errorf("204 must carry no body, got: %s", rr2.Body.String())
	}
}

// An empty poll must swap nothing at all. Rendering the rows partial here is
// what stacked copies of "No events in the last 1h" into the middle of the
// list, because that empty state lives inside the polled partial.
func TestTailEmptyPollRendersNoEmptyState(t *testing.T) {
	h, _ := newTailHandler(t)

	rr := tailPoll(t, h, "since=1h&since_seq=0")

	if rr.Code != 204 {
		t.Fatalf("status = %d, want 204", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "No events") {
		t.Errorf("tail emitted the empty state: %s", rr.Body.String())
	}
}

// Without a usable cursor the tail must neither replay the ring nor answer
// 204: a 204 carries no out-of-band cursor, so the poll would never learn
// its position and would stay stuck. It syncs and sends no rows.
func TestTailWithoutCursorSyncsInsteadOfReplaying(t *testing.T) {
	h, fh := newTailHandler(t)
	fh.Push("proj_1", firehose.Event{Timestamp: time.Now(), Category: "app", Outcome: "routed", Raw: []byte("existing")})

	rr := tailPoll(t, h, "")

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if strings.Contains(body, "existing") {
		t.Errorf("replayed the buffer with no cursor: %s", body)
	}
	if !strings.Contains(body, `value="1"`) {
		t.Errorf("did not hand back the current cursor: %s", body)
	}
}

// The list reads newest at the top. Batches are prepended with
// hx-swap="afterbegin", so each batch must itself be newest first or the
// oldest row in it lands above everything already on screen.
func TestTailRendersNewestFirst(t *testing.T) {
	h, fh := newTailHandler(t)
	now := time.Now()
	fh.Push("proj_1", firehose.Event{Timestamp: now.Add(-time.Second), Category: "app", Outcome: "routed", Raw: []byte("older-line")})
	fh.Push("proj_1", firehose.Event{Timestamp: now, Category: "app", Outcome: "routed", Raw: []byte("newer-line")})

	rr := tailPoll(t, h, "since_seq=0")

	body := rr.Body.String()
	newer, older := strings.Index(body, "newer-line"), strings.Index(body, "older-line")
	if newer < 0 || older < 0 {
		t.Fatalf("rows missing: %s", body)
	}
	if newer > older {
		t.Errorf("oldest row rendered first; batch is not newest-first: %s", body)
	}
}
