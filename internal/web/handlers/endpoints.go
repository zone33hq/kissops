// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// endpointsProjectLister is the narrow MetaStore surface the Endpoints page
// uses — just enough to populate the project picker. Defining it locally
// keeps the handler's test fakes small.
type endpointsProjectLister interface {
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
}

// endpointsReleaseLister is the slice of ErrorStore the Endpoints page reads
// for the "Releases observed in this window" strip. Declared separately from
// the project lister so the existing handler tests don't need to know about
// release plumbing; the wire-up in `app` passes the EventStore here.
type endpointsReleaseLister interface {
	ListProjectReleases(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since time.Time, limit int) ([]domain.ProjectRelease, error)
}

// EndpointsHandler renders the per-project endpoint performance table.
// Current window is the last 24h (read from raw transaction_events); the
// prev window for the regression-detection column is the matching 24h
// starting 7 days ago (read from transaction_rollup_hourly).
type EndpointsHandler struct {
	meta     endpointsProjectLister
	txs      domain.TransactionStore
	releases endpointsReleaseLister // optional; nil hides the release strip
	tmpl     map[string]*template.Template
}

func NewEndpointsHandler(meta endpointsProjectLister, txs domain.TransactionStore, tmpl map[string]*template.Template) *EndpointsHandler {
	return &EndpointsHandler{meta: meta, txs: txs, tmpl: tmpl}
}

// WithReleases enables the "Releases observed in this window" strip at the
// top of the Endpoints page. Optional — the page renders without it when not
// configured (e.g. in tests that don't construct an EventStore).
func (h *EndpointsHandler) WithReleases(r endpointsReleaseLister) *EndpointsHandler {
	h.releases = r
	return h
}

// endpointRow is the template view-model: domain.EndpointStat plus the
// rendered delta-vs-7d-ago column.
type endpointRow struct {
	domain.EndpointStat
	DeltaPct    float64           // signed percent change (positive = slower than 7d ago); only meaningful when DeltaState ∈ {stable,up,down}
	DeltaState  domain.DeltaState // baselining|no_baseline|stable|up|down — drives template rendering
	StatusColor string            // "rose" if error_rate > 0.01 else "" (gray)
}

func (h *EndpointsHandler) List(w http.ResponseWriter, r *http.Request) {
	uid, ok := auth.UserFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	email, _ := auth.UserEmailFromContext(r.Context())

	projects, _ := h.meta.ListProjects(r.Context(), orgID)
	projectID := r.URL.Query().Get("project")
	if projectID == "" && len(projects) > 0 {
		projectID = string(projects[0].ID)
	}
	var projectName string
	var project *domain.Project
	for i, p := range projects {
		if string(p.ID) == projectID {
			projectName = p.Name
			project = &projects[i]
			break
		}
	}

	sort := r.URL.Query().Get("sort")
	dir := r.URL.Query().Get("dir")
	if sort == "" {
		sort = "hits"
	}
	if dir == "" {
		dir = "desc"
	}
	desc := dir == "desc"

	rows := []endpointRow{}
	if projectID != "" {
		now := time.Now().UTC()
		windowStart := now.Add(-24 * time.Hour)
		// The prev window is read from hourly rollup buckets, so align it to the
		// hour. Unaligned bounds can only ever be approximated by whole buckets —
		// better to ask for exactly what the data can answer.
		prevEnd := now.Truncate(time.Hour).Add(-7 * 24 * time.Hour)
		stats, err := h.txs.ListEndpointStats(r.Context(), domain.EndpointStatQuery{
			OrgID:       orgID,
			ProjectID:   domain.ProjectID(projectID),
			WindowStart: windowStart,
			WindowEnd:   now,
			PrevStart:   prevEnd.Add(-24 * time.Hour),
			PrevEnd:     prevEnd,
			SortBy:      sort,
			SortDesc:    desc,
			Limit:       200,
		})
		if err != nil {
			http.Error(w, "list endpoints: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// Project age decides "baselining" globally; per-row we still suppress
		// the delta when prev had no traffic. Order matters: baselining wins
		// over no_baseline so a fresh project doesn't render dozens of "—".
		projectBaselining := project != nil && IsBaselining(project.CreatedAt, now)
		rows = make([]endpointRow, 0, len(stats))
		for _, s := range stats {
			row := endpointRow{EndpointStat: s}
			switch {
			case projectBaselining:
				row.DeltaState = domain.DeltaBaselining
			case !s.HasPrev || s.PrevAvgMs == 0:
				row.DeltaState = domain.DeltaNoBaseline
			default:
				row.DeltaPct = (s.AvgMs - s.PrevAvgMs) / s.PrevAvgMs * 100
				switch {
				case row.DeltaPct >= 10:
					row.DeltaState = domain.DeltaUp
				case row.DeltaPct <= -10:
					row.DeltaState = domain.DeltaDown
				default:
					row.DeltaState = domain.DeltaStable
				}
			}
			if s.ErrorRate > 0.01 {
				row.StatusColor = "rose"
			}
			rows = append(rows, row)
		}
	}

	// Surface the baselining state to the template so the page can render a
	// once-per-project hint (instead of repeating "baselining" in every cell
	// tooltip). When project is nil — no projects yet — we skip; the template
	// already hides the table in that case.
	var (
		baselining       bool
		baselineProgress string
		baselinedAt      time.Time
		releases         []domain.ProjectRelease
	)
	if project != nil {
		now := time.Now().UTC()
		baselining = IsBaselining(project.CreatedAt, now)
		baselineProgress = BaselineProgress(project.CreatedAt, now)
		baselinedAt = project.CreatedAt.Add(BaselineWindow)
		if h.releases != nil {
			// Match the table window (last 24h). 5 is enough for the strip
			// without wrapping — agencies very rarely ship more than that in
			// a day per project; busier projects can revisit later.
			releases, _ = h.releases.ListProjectReleases(r.Context(), orgID, project.ID, now.Add(-24*time.Hour), 5)
		}
	}
	data := map[string]any{
		"User":             uid,
		"UserEmail":        email,
		"OrgID":            orgID,
		"Projects":         projects,
		"ProjectID":        projectID,
		"ProjectName":      projectName,
		"Rows":             rows,
		"Sort":             sort,
		"Dir":              dir,
		"SortLinks":        sortLinkBuilder(projectID, sort, desc),
		"WindowHours":      24,
		"PrevOffsetDay":    7,
		"Baselining":       baselining,
		"BaselineProgress": baselineProgress,
		"BaselinedAt":      baselinedAt,
		"Releases":         releases,
	}
	tmpl, ok2 := h.tmpl["endpoints_list"]
	if !ok2 {
		http.Error(w, "template not found: endpoints_list", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// sortLinkBuilder returns a function the template uses to render a sortable
// header cell. The returned link preserves the current project and flips the
// direction when the active column is clicked again.
func sortLinkBuilder(projectID, activeSort string, activeDesc bool) func(col string) template.URL {
	return func(col string) template.URL {
		nextDir := "desc"
		if col == activeSort && activeDesc {
			nextDir = "asc"
		}
		v := url.Values{}
		if projectID != "" {
			v.Set("project", projectID)
		}
		v.Set("sort", col)
		v.Set("dir", nextDir)
		return template.URL("?" + v.Encode()) //nolint:gosec // G203: a relative query string built by url.Values.Encode
	}
}
