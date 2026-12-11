// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/debugbar"
)

// debugRing is the narrow ring surface these pages need.
type debugRing interface {
	List() []*debugbar.Capture
	Get(id string) *debugbar.Capture
	Latest() *debugbar.Capture
}

type DebugHandler struct {
	ring      debugRing
	tmpl      map[string]*template.Template
	explainer explainer
}

func NewDebugHandler(ring debugRing, tmpl map[string]*template.Template) *DebugHandler {
	return &DebugHandler{ring: ring, tmpl: tmpl}
}

// explainer is the optional EQP hook. nil hides the Explain buttons.
type explainer interface {
	ExplainQueryPlan(ctx context.Context, query string) ([]string, error)
}

// WithExplainer enables EXPLAIN QUERY PLAN on the detail page.
func (h *DebugHandler) WithExplainer(e explainer) *DebugHandler {
	h.explainer = e
	return h
}

// debugAllowed gates every /debug surface.
//
// Three conditions, not two. The third — rejecting api_key principals — is
// load-bearing: auth.APIKeyMiddleware authenticates a kops_ bearer token by
// synthesizing Membership{Role: "admin", Source: "api_key"}, so an
// owner-or-admin role check alone returns true for any valid machine token.
// That is not reachable today (apiKeyMW is absent from the "/" chain), but the
// gate would be one wiring change away from handing every captured statement
// in the process to a machine client, and nothing about that change would look
// dangerous while making it.
func debugAllowed(ctx context.Context) bool {
	orgID, ok := auth.ActiveOrgFromContext(ctx)
	if !ok {
		return false
	}
	uid, ok := auth.UserFromContext(ctx)
	if !ok {
		return false
	}
	ms, ok := auth.MembershipsFromContext(ctx)
	if !ok {
		return false
	}
	for _, m := range ms {
		if m.OrgID != orgID || m.UserID != uid {
			continue
		}
		if m.Source == "api_key" {
			return false
		}
		return m.Role == "owner" || m.Role == "admin"
	}
	return false
}

// List renders the ring, newest first.
func (h *DebugHandler) List(w http.ResponseWriter, r *http.Request) {
	if !debugAllowed(r.Context()) {
		http.NotFound(w, r)
		return
	}
	captures := h.ring.List()
	rows := make([]map[string]any, 0, len(captures))
	for _, c := range captures {
		groups := debugbar.Group(c.Queries)
		dupes := 0
		for _, g := range groups {
			if g.NPlus1 {
				dupes++
			}
		}
		rows = append(rows, map[string]any{
			"Capture": c,
			"Queries": len(c.Queries),
			"Dupes":   dupes,
		})
	}
	h.render(w, r, "debug_requests", map[string]any{"Rows": rows})
}

// Detail renders one capture's grouped statements.
func (h *DebugHandler) Detail(w http.ResponseWriter, r *http.Request) {
	if !debugAllowed(r.Context()) {
		http.NotFound(w, r)
		return
	}
	c := h.ring.Get(r.PathValue("id"))
	if c == nil {
		http.Error(w, "capture expired", http.StatusNotFound)
		return
	}
	h.render(w, r, "debug_request_detail", map[string]any{
		"Capture":     c,
		"Groups":      debugbar.Group(c.Queries),
		"ShowExplain": h.explainer != nil,
	})
}

// Last renders the footer badge for the most recent capture.
//
// The badge is fetched rather than rendered inline because a page cannot
// report its own final query count: the template executes before the response
// completes. Fetching after load — and again after each HTMX swap — reads the
// finished capture out of the ring instead.
//
// It asks for the capture belonging to a specific path rather than simply the
// newest one. "Newest" is the wrong thing to show: one page view produces
// several captures, because the page fires its own HTMX sub-requests — /logs
// alone triggers /logs/sparks and /logs/tail — and whichever finishes last
// wins Ring.Latest(). The badge then reports a sub-request's query count as if
// it were the page's. Scoping by path makes the answer deterministic.
func (h *DebugHandler) Last(w http.ResponseWriter, r *http.Request) {
	if !debugAllowed(r.Context()) {
		http.NotFound(w, r)
		return
	}
	tmpl, ok := h.tmpl["debug_badge"]
	if !ok {
		http.Error(w, "template missing", http.StatusInternalServerError)
		return
	}
	data := map[string]any{}
	if c := h.badgeCapture(r.URL.Query().Get("path")); c != nil {
		dupes := 0
		for _, g := range debugbar.Group(c.Queries) {
			if g.NPlus1 {
				dupes++
			}
		}
		data["Capture"] = c
		data["Queries"] = len(c.Queries)
		data["Dupes"] = dupes
		data["Warn"] = dupes > 0 || c.Total.Milliseconds() > 500
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The badge reports live state that changes on every request, so a cached
	// copy is always wrong. Without this a browser is free to apply heuristic
	// freshness to a 200 carrying no validator and serve a stale badge for the
	// rest of the session.
	w.Header().Set("Cache-Control", "no-store")
	if err := tmpl.ExecuteTemplate(w, "badge", data); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
	}
}

// badgeCapture returns the newest capture for path, or the newest capture of
// any path when path is empty or has no capture yet.
//
// The fallback matters for the first badge fetch after a server restart and
// for any caller that cannot supply a path; showing a slightly wrong number
// beats showing nothing on a debug surface.
func (h *DebugHandler) badgeCapture(path string) *debugbar.Capture {
	if path == "" {
		return h.ring.Latest()
	}
	for _, c := range h.ring.List() { // newest first
		if c.Path == path {
			return c
		}
	}
	return h.ring.Latest()
}

// Explain runs EQP for one captured statement and returns an HTML fragment.
func (h *DebugHandler) Explain(w http.ResponseWriter, r *http.Request) {
	if !debugAllowed(r.Context()) {
		http.NotFound(w, r)
		return
	}
	if h.explainer == nil {
		http.Error(w, "explain unavailable", http.StatusNotFound)
		return
	}
	c := h.ring.Get(r.PathValue("id"))
	if c == nil {
		http.Error(w, "capture expired", http.StatusNotFound)
		return
	}
	i, err := strconv.Atoi(r.URL.Query().Get("i"))
	if err != nil || i < 0 || i >= len(c.Queries) {
		http.Error(w, "no such query", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	plan, err := h.explainer.ExplainQueryPlan(r.Context(), c.Queries[i].SQL)
	if err != nil {
		// Never a 500: a failed plan is information, not an outage.
		fmt.Fprintf(w, `<p class="text-amber-400 text-xs">explain failed: %s</p>`, template.HTMLEscapeString(err.Error()))
		return
	}
	fmt.Fprint(w, `<pre class="text-xs text-slate-300 mt-2 whitespace-pre-wrap">`)
	for _, line := range plan {
		cls := "text-slate-300"
		if strings.HasPrefix(line, "SCAN") {
			cls = "text-amber-400"
		}
		fmt.Fprintf(w, `<span class="%s">%s</span>`+"\n", cls, template.HTMLEscapeString(line))
	}
	fmt.Fprint(w, `</pre><p class="text-xs text-slate-500">Planned with unbound parameters.</p>`)
}

func (h *DebugHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	tmpl, ok := h.tmpl[page]
	if !ok {
		http.Error(w, "template missing", http.StatusInternalServerError)
		return
	}
	ctx := r.Context()
	if uid, ok := auth.UserFromContext(ctx); ok {
		data["User"] = uid
	}
	if email, ok := auth.UserEmailFromContext(ctx); ok {
		data["UserEmail"] = email
	}
	if orgID, ok := auth.ActiveOrgFromContext(ctx); ok {
		data["OrgID"] = orgID
	}
	// Deliberate fallback: MergeChrome below overwrites this with the same
	// value whenever ChromeMiddleware ran, but a caller that reaches this
	// render directly — a test calling h.List/h.Detail/h.Last without going
	// through the real middleware chain, for instance — never populates the
	// Chrome context value, and the badge must still know the flag is on.
	data["DebugBar"] = true
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", MergeChrome(ctx, data)); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
	}
}
