// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
)

func TestParseAgentTime(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	cases := map[string]time.Time{
		"":                     {},
		"90m":                  now.Add(-90 * time.Minute),
		"24h":                  now.Add(-24 * time.Hour),
		"7d":                   now.Add(-7 * 24 * time.Hour),
		"2026-09-13T08:30:00Z": time.Date(2026, 9, 13, 8, 30, 0, 0, time.UTC),
	}
	for in, want := range cases {
		got, err := parseAgentTime(in, now)
		if err != nil || !got.Equal(want) {
			t.Errorf("parseAgentTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"yesterday", "-5m", "7w", "2026-09-13"} {
		if _, err := parseAgentTime(bad, now); err == nil {
			t.Errorf("parseAgentTime(%q) accepted", bad)
		}
	}
}

// TestAgentWindowNeverEchoesInput is I2: an error body lands unfiltered in
// agent_audit.output_gz, so a bad since or until is answered with a fixed
// message, whatever the caller sent.
func TestAgentWindowNeverEchoesInput(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	bad := "alice.martin@example.com Bearer abcDEF" + "123456789xyz"
	for _, param := range []string{"since", "until"} {
		_, _, e := agentWindow(url.Values{param: {bad}}, now, 0)
		if e == nil || e.status != http.StatusBadRequest {
			t.Fatalf("%s=%q accepted", param, bad)
		}
		want := "invalid " + param + ": use a duration like 24h or 7d, or an RFC3339 time"
		if e.body.Message != want {
			t.Errorf("%s message = %q, want %q", param, e.body.Message, want)
		}
	}
	if _, err := parseAgentTime(bad, now); err == nil || strings.Contains(err.Error(), "alice") {
		t.Errorf("parseAgentTime error = %v, want one that does not quote the input", err)
	}
}

func TestAgentPageAndCursor(t *testing.T) {
	limit, offset, e := agentPage(url.Values{})
	if e != nil || limit != agentDefaultLimit || offset != 0 {
		t.Fatalf("defaults: %d %d %v", limit, offset, e)
	}
	if limit, _, _ = agentPage(url.Values{"limit": {"5000"}}); limit != agentMaxLimit {
		t.Errorf("limit is not capped: %d", limit)
	}
	for _, bad := range []url.Values{{"limit": {"0"}}, {"limit": {"x"}}, {"cursor": {"not-a-cursor"}}} {
		if _, _, e := agentPage(bad); e == nil || e.status != 400 {
			t.Errorf("agentPage(%v) accepted", bad)
		}
	}
	items := []int{0, 1, 2, 3, 4}
	page, next := pageOf(items, 0, 2, agentMaxOffset)
	if len(page) != 2 || next == "" {
		t.Fatalf("first page = %v, next %q", page, next)
	}
	_, offset, e = agentPage(url.Values{"cursor": {next}})
	if e != nil || offset != 2 {
		t.Fatalf("cursor round-trip: offset %d, %v", offset, e)
	}
	if page, next = pageOf(items, 4, 2, agentMaxOffset); len(page) != 1 || next != "" {
		t.Errorf("last page = %v, next %q", page, next)
	}
	if page, next = pageOf(items, 9, 2, agentMaxOffset); len(page) != 0 || next != "" {
		t.Errorf("past the end = %v, next %q", page, next)
	}
	if _, next = pageOf(items, 0, 2, 2); next != "" {
		t.Errorf("a page ending at maxRows must not offer a cursor")
	}

	// A merged list can hold more rows than maxRows: a page never reaches
	// past it.
	many := make([]int, 600)
	if page, next = pageOf(many, 480, 50, agentLogsMaxRows); len(page) != agentLogsMaxRows-480 || next != "" {
		t.Errorf("page at offset 480, limit 50, maxRows %d = %d rows, next %q; want %d and no cursor", agentLogsMaxRows, len(page), next, agentLogsMaxRows-480)
	}
	if page, next = pageOf(many, 520, 50, agentLogsMaxRows); len(page) != 0 || next != "" {
		t.Errorf("page at offset 520, past maxRows = %d rows, next %q; want none", len(page), next)
	}
}

func TestKeepFramesPrefersInAppNearTheCrash(t *testing.T) {
	var frames []domain.StackFrame
	for i := 0; i < 50; i++ {
		frames = append(frames, domain.StackFrame{Lineno: i, InApp: i%5 == 0}) // 10 in-app frames
	}
	kept, omitted := keepFrames(frames)
	if len(kept) != agentMaxFrames || omitted != 20 {
		t.Fatalf("kept %d, omitted %d", len(kept), omitted)
	}
	inApp := 0
	for i, f := range kept {
		if f.InApp {
			inApp++
		}
		if i > 0 && f.Lineno <= kept[i-1].Lineno {
			t.Fatal("frames are out of their original order")
		}
	}
	if inApp != 10 || kept[len(kept)-1].Lineno != 49 {
		t.Errorf("in-app kept %d (want 10), last frame %d (want 49)", inApp, kept[len(kept)-1].Lineno)
	}
	short := frames[:3]
	if got, n := keepFrames(short); len(got) != 3 || n != 0 {
		t.Errorf("short stack changed: %d %d", len(got), n)
	}
}

func TestCapVars(t *testing.T) {
	small := map[string]any{"a": 1, "b": "two"}
	if got, cut := capVars(nil, small); len(got) != 2 || cut {
		t.Errorf("small vars changed: %v %v", got, cut)
	}
	// b does not fit after a; c still does: an oversized variable is
	// skipped, not the end of the frame.
	big := map[string]any{"a": strings.Repeat("x", 600), "b": strings.Repeat("y", 600), "c": 3}
	got, cut := capVars(nil, big)
	if !cut || len(got) != 2 || got["a"] == nil || got["b"] != nil || got["c"] == nil {
		t.Errorf("big vars: %v cut=%v; want a and c, cut", slices.Sorted(maps.Keys(got)), cut)
	}
}

// TestCapVarsMeasuresAfterLens: tokens are longer than what they replace, so
// the 1 KB cap is measured on the variables as the agent receives them. 70
// short emails are 489 bytes raw and well over 1 KB once tokenized.
func TestCapVarsMeasuresAfterLens(t *testing.T) {
	lens := privacy.NewLens([]byte("0123456789abcdef0123456789abcdef"))
	emails := strings.TrimSpace(strings.Repeat("a@b.co ", 70))
	vars := map[string]any{"a": emails, "b": strings.Repeat("x", 700)}
	if raw, _ := json.Marshal(map[string]any{"a": emails}); len(raw) > agentVarsMax {
		t.Fatalf("precondition: a is %d bytes raw; it must fit the cap before tokenizing", len(raw))
	}
	got, cut := capVars(lens, vars)
	if !cut || got["a"] != nil || got["b"] == nil {
		t.Errorf("vars kept %v cut=%v; want a skipped (over 1 KB once tokenized) and b kept", slices.Sorted(maps.Keys(got)), cut)
	}
	if sent, _ := json.Marshal(lens.Value(got)); len(sent) > agentVarsMax {
		t.Errorf("vars as sent are %d bytes, over the %d cap", len(sent), agentVarsMax)
	}
}

func TestToAgentLogTokenizesBeforeCutting(t *testing.T) {
	lens := privacy.NewLens([]byte("0123456789abcdef0123456789abcdef"))
	ag := &auth.AgentRequest{Lens: lens}
	raw := strings.Repeat("é", agentLogRawMax/2-10) + " bob@example.com trailing"
	got := toAgentLog(ag, domain.LogEvent{Raw: []byte(raw), Category: "app"}, "shop")
	// 4076 bytes of "é", then the email: tokenized first, the cut at 4 KB
	// lands inside the token, never inside the address.
	if !got.RawTruncated || len(got.Raw) > agentLogRawMax || strings.Contains(got.Raw, "bob@") || !strings.Contains(got.Raw, "‹email:") {
		t.Errorf("truncated=%v len=%d tail %q", got.RawTruncated, len(got.Raw), got.Raw[len(got.Raw)-20:])
	}
	if !utf8.ValidString(got.Raw) {
		t.Error("the cut split a rune")
	}
	short := toAgentLog(&auth.AgentRequest{}, domain.LogEvent{Raw: []byte("ok")}, "shop")
	if short.RawTruncated || short.Raw != "ok" {
		t.Errorf("short raw changed: %+v", short)
	}
}

// TestAgentLogCategoryParamNormalizes and TestAgentLogSignal pin the shared
// category -> signal helper (M6): requireAgentRoute (internal/app/authz.go)
// and agentLogCategories both go through AgentLogCategoryParam/AgentLogSignal,
// so the route's signal check and the data filter cannot drift on the
// "logs:" mapping.
func TestAgentLogCategoryParamNormalizes(t *testing.T) {
	cases := map[string]string{
		"":       "",
		"   ":    "",
		"app":    "app",
		" App ":  "app",
		"AUDIT":  "audit",
		"access": "access",
	}
	for in, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/x?category="+url.QueryEscape(in), nil)
		if got := AgentLogCategoryParam(req); got != want {
			t.Errorf("AgentLogCategoryParam(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAgentLogSignal(t *testing.T) {
	cases := map[string]string{"": "", "app": "logs:app", "access": "logs:access", "audit": "logs:audit", "other": "logs:other"}
	for cat, want := range cases {
		if got := AgentLogSignal(cat); got != want {
			t.Errorf("AgentLogSignal(%q) = %q, want %q", cat, got, want)
		}
	}
}

func TestAgentLogCategoriesUsesTheSharedParam(t *testing.T) {
	ag := &auth.AgentRequest{Scope: domain.AgentScope{Signals: []string{domain.SignalLogsApp, domain.SignalLogsAudit}}}
	req := httptest.NewRequest(http.MethodGet, "/x?category=%20AUDIT%20", nil)
	if got := agentLogCategories(req, ag); len(got) != 1 || got[0] != "audit" {
		t.Errorf("agentLogCategories with a named category = %v, want [audit]", got)
	}
	none := httptest.NewRequest(http.MethodGet, "/x", nil)
	if got := agentLogCategories(none, ag); len(got) != 2 || got[0] != "app" || got[1] != "audit" {
		t.Errorf("agentLogCategories with no category = %v, want every granted category in AgentSignals order", got)
	}
}
