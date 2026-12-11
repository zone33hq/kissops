// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// HomeMetaStore is the narrow MetaStore subset the home grid needs. It is
// WarroomMetaStore plus ListProjects so the grid can iterate the org's
// projects and reuse the per-project Warroom card computations.
type HomeMetaStore interface {
	WarroomMetaStore
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
}

type HomeHandler struct {
	meta    HomeMetaStore
	events  WarroomEventStore
	warroom *WarroomHandler
	tmpl    map[string]*template.Template
}

func NewHomeHandler(meta HomeMetaStore, events WarroomEventStore, warroom *WarroomHandler, tmpl map[string]*template.Template) *HomeHandler {
	return &HomeHandler{meta: meta, events: events, warroom: warroom, tmpl: tmpl}
}

// ProjectSummary is one cell in the multi-project home grid.
type ProjectSummary struct {
	Project     domain.Project
	Status      string // "ok" | "warn" | "crit" | "setup"
	StatusLabel string // "OK" | "WARN" | "DOWN" | "SETUP"
	Cards       []Card // 4 micro-cards: uptime, errors, backups, logs
}

// Index renders the multi-project overview at GET /. Empty state branches to
// the onboarding hero so a first-login user gets a clear next action instead
// of an empty grid.
func (h *HomeHandler) Index(w http.ResponseWriter, r *http.Request) {
	// "GET /" is registered as a subtree pattern, so ServeMux routes every path
	// no other route claims here — /robots.txt, /apple-touch-icon.png,
	// /.well-known/appspecific/com.chrome.devtools.json, and typos. Without
	// this guard each rendered the full home page: HTTP 200, ~10 KB of HTML,
	// and 27 queries including an N+1, per request.
	//
	// The cost was borne per authenticated user, not by anonymous traffic:
	// this handler sits behind auth.RequireUser, so an unauthenticated probe
	// is redirected (303) before reaching it. What made it add up is that a
	// logged-in browser issues several such requests per page view on its own.
	//
	// The cost was invisible because middleware.Timing already discards
	// samples matching "GET /" with a non-root path (timing.go), so it never
	// reached the latency figures on /usage — the workaround lived in the
	// metrics layer while the routing layer kept doing the work.
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	// The status grid must show only what this member may open, or a
	// project-scoped contractor reads every client's name off the home page.
	// ChromeMiddleware already filtered the list; re-querying would undo it.
	projects := VisibleProjectsFromContext(r.Context())
	if projects == nil {
		var err error
		projects, err = h.meta.ListProjects(r.Context(), orgID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if len(projects) == 0 {
		h.renderOnboarding(w, r, orgID)
		return
	}

	now := time.Now().UTC()
	summaries := make([]ProjectSummary, 0, len(projects))
	for i := range projects {
		p := projects[i]
		cards := []Card{
			h.warroom.uptimeCard(r.Context(), orgID, p.ID),
			h.warroom.errorsCard(r.Context(), orgID, p.ID, now),
			h.warroom.backupsCard(r.Context(), orgID, p.ID, now),
			h.warroom.logsCard(r.Context(), orgID, p.ID, now),
		}
		kind, label := rollupCardStatus(cards)
		// The bootstrap "default" project is an empty placeholder until the
		// first token is used. Once a real project exists, its SETUP card is
		// noise on the grid; it stays listed on /projects and in the switcher.
		if p.Slug == "default" && kind == "setup" && len(projects) > 1 {
			continue
		}
		summaries = append(summaries, ProjectSummary{
			Project:     p,
			Status:      kind,
			StatusLabel: label,
			Cards:       cards,
		})
	}

	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	data := map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Now":       now,
		"Summaries": summaries,
	}
	h.render(w, r, "home", data)
}

func (h *HomeHandler) renderOnboarding(w http.ResponseWriter, r *http.Request, orgID domain.OrgID) {
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	h.render(w, r, "home_onboarding", map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
	})
}

func (h *HomeHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	t, ok := h.tmpl[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}

// rollupCardStatus returns the worst-of badge across the cards. Order of
// escalation: crit > warn > setup > ok. Unlike rollupHealth (used for the
// Warroom page header), this one preserves "setup" so a not-yet-wired project
// shows as SETUP on the home grid instead of misleadingly reading WARN.
func rollupCardStatus(cards []Card) (kind, label string) {
	var crit, warn, setup bool
	for _, c := range cards {
		switch c.BadgeKind {
		case "crit":
			crit = true
		case "warn":
			warn = true
		case "setup":
			setup = true
		}
	}
	switch {
	case crit:
		return "crit", "DOWN"
	case warn:
		return "warn", "WARN"
	case setup:
		return "setup", "SETUP"
	default:
		return "ok", "OK"
	}
}
