// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

const (
	// feedLookback is how far behind the client's cursor the feed looks. A
	// timeline entry is stamped with the escalator tick's start time, and that
	// clock is shared by every org in the tick. Sends are sequential with
	// multi-second timeouts, so a row can be written minutes after its
	// timestamp; a poll landing in between would move the cursor past a row
	// that does not exist yet. The client dedups on key, so a wide overlap
	// costs nothing.
	feedLookback = 10 * time.Minute
	// feedMaxAge bounds a stale cursor (a laptop back from sleep).
	feedMaxAge = time.Hour
	feedRows   = 20
	// feedFetch is larger than the page: the project-scope filter runs after
	// the SQL limit, so a scoped member must not be starved by hidden rows.
	feedFetch = 100
)

type feedAlert struct {
	Key      string `json:"key"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Project  string `json:"project"`
	Reason   string `json:"reason"`
	URL      string `json:"url"`
}

type feedResponse struct {
	Now    string      `json:"now"`
	Alerts []feedAlert `json:"alerts"`
}

// feedHit is one candidate row before the project-visibility filter.
type feedHit struct {
	key    string
	reason string
	alert  domain.Alert
}

// Feed answers GET /alerts/feed: what is new for this member since their
// cursor. It backs the desktop popup (static/popup.js), is read-only, and
// returns less than GET /alerts does.
//
//	mode=all   alerts opened since the cursor that are still open
//	mode=mine  pages sent to me and assignments to me since the cursor
func (h *AlertsHandler) Feed(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := auth.ActiveOrgFromContext(ctx)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	uid, _ := auth.UserFromContext(ctx)

	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "all"
	}
	if mode != "all" && mode != "mine" {
		http.Error(w, "mode must be all or mine", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	since, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
	if err != nil {
		since = now // no cursor yet: only the lookback window
	}
	if oldest := now.Add(-feedMaxAge); since.Before(oldest) {
		since = oldest
	}
	since = since.Add(-feedLookback)

	var hits []feedHit
	if mode == "all" {
		alerts, err := h.meta.ListAlertsOpenedSince(ctx, orgID, since, feedFetch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, a := range alerts {
			hits = append(hits, feedHit{key: string(a.ID), reason: "fired", alert: a})
		}
	} else {
		kinds := []string{domain.TimelineKindNotified, domain.TimelineKindAssigned}
		entries, err := h.meta.ListTimelineForUserSince(ctx, orgID, uid, kinds, since, feedFetch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, e := range entries {
			if len(hits) >= feedRows {
				break
			}
			// Assigning an alert to yourself is not news to you.
			if e.Kind == domain.TimelineKindAssigned && e.ActorID != nil && *e.ActorID == uid {
				continue
			}
			// One lookup per entry, bounded by feedFetch (the loop stops at
			// feedRows visible hits); an alert acked or resolved since the
			// page went out is no longer worth a popup.
			a, err := h.meta.GetAlert(ctx, orgID, e.AlertID)
			if err != nil || a == nil || a.Status != domain.AlertStatusOpen {
				continue
			}
			reason := "paged"
			if e.Kind == domain.TimelineKindAssigned {
				reason = "assigned"
			}
			hit := feedHit{key: e.ID, reason: reason, alert: *a}
			// Filter as we go so we stop after feedRows visible hits.
			hits = append(hits, KeepAllowedProjects(ctx, []feedHit{hit}, func(x feedHit) domain.ProjectID { return x.alert.ProjectID })...)
		}
	}

	// Same rule as the alerts list: a project-scoped member never sees an
	// alert from a project outside their scope.
	hits = KeepAllowedProjects(ctx, hits, func(x feedHit) domain.ProjectID { return x.alert.ProjectID })
	if len(hits) > feedRows {
		hits = hits[:feedRows]
	}

	projects, _ := h.meta.ListProjects(ctx, orgID)
	slugs := ProjectSlugs(projects)

	out := feedResponse{Now: now.Format(time.RFC3339Nano), Alerts: make([]feedAlert, 0, len(hits))}
	for _, hit := range hits {
		out.Alerts = append(out.Alerts, feedAlert{
			Key:      hit.key,
			ID:       string(hit.alert.ID),
			Title:    hit.alert.Title,
			Severity: string(hit.alert.Severity),
			Project:  slugs[hit.alert.ProjectID],
			Reason:   hit.reason,
			URL:      "/alerts/" + string(hit.alert.ID),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
