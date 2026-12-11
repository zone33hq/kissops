// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/metrics"
)

type ErrorsMetaStore interface {
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
	GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error)
	IsOrgMember(ctx context.Context, orgID domain.OrgID, userID domain.UserID) (bool, error)
	ListRoutingKeys(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.RoutingKey, error)
}

type ErrorsEventStore interface {
	ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error)
	GetErrorGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string) (*domain.ErrorGroup, error)
	ListErrorEvents(ctx context.Context, q domain.ErrorEventQuery) ([]domain.ErrorEvent, error)
	UpdateGroupStatus(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, status string) error
	SetGroupAssignee(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, assignee *domain.UserID) error
	SetGroupSnooze(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, until *time.Time) error
	SetGroupIssueURL(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, url string) error
	SetGroupAlertRule(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, threshold, windowMinutes *int, routingKeyID *domain.RoutingKeyID) error
	RecordErrorTimeline(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, kind string, actor, target *domain.UserID, body string, at time.Time) error
	ListErrorTimeline(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string, limit int) ([]domain.ErrorGroupTimelineEntry, error)
	BucketErrorsForGroups(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, since, until time.Time, buckets int) (map[string][]uint32, error)
	LastEventBeforePerGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, cutoff time.Time) (map[string]time.Time, error)
}

// regressionQuietWindow is the silence threshold for the RESURFACED badge.
// 48h is long enough that "fixed it, deploy verified, all good for two days"
// reads as quiet, and short enough that a Friday regression doesn't get lost
// in the noise by Monday.
const regressionQuietWindow = 48 * time.Hour

type errorGroupRow struct {
	domain.ErrorGroup
	Sparkline     template.HTML
	Regression    domain.GroupRegression
	AssigneeEmail string // empty when AssigneeUser is nil
	IsSnoozed     bool   // true when snoozed_until > now
}

type ErrorsHandler struct {
	meta      ErrorsMetaStore
	events    ErrorsEventStore
	templates map[string]*template.Template
}

func NewErrorsHandler(meta ErrorsMetaStore, events ErrorsEventStore, templates map[string]*template.Template) *ErrorsHandler {
	return &ErrorsHandler{meta: meta, events: events, templates: templates}
}

func (h *ErrorsHandler) ListGroups(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	query := domain.ErrorGroupQuery{
		OrgID:  orgID,
		Search: strings.TrimSpace(q.Get("q")),
		Status: q.Get("status"),
		Limit:  50,
		Offset: atoiOr(q.Get("offset"), 0),
	}
	switch src := q.Get("source"); src {
	case "browser", "server":
		query.Source = src
	}
	// Take the project from the chrome middleware, not the raw query param:
	// it has already validated that the member may see it, and it defaults a
	// project-scoped member into one of theirs. Reading q.Get("project")
	// directly meant a scoped member with no ?project= got the org-wide list,
	// which is every other client's errors.
	if pid := CurrentProjectIDFromContext(r.Context()); pid != "" {
		p := pid
		query.ProjectID = &p
	}
	if since := q.Get("since"); since != "" {
		if d, err := time.ParseDuration(since); err == nil {
			t := time.Now().UTC().Add(-d)
			query.Since = &t
		}
	}
	rawStatus := query.Status
	switch rawStatus {
	case "":
		// Default: open and not currently snoozed.
		query.Status = "open"
		query.SnoozeFilter = "active"
	case "snoozed":
		// Pseudo-status: any open group whose snooze hasn't expired.
		query.Status = "open"
		query.SnoozeFilter = "snoozed"
	case "any":
		query.Status = ""
		// SnoozeFilter stays empty — show everything.
	default:
		// open / resolved / muted — no implicit snooze filter; once a user
		// asks for "resolved" they want to see resolved groups regardless.
	}

	groups, err := h.events.ListErrorGroups(r.Context(), query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	rows := make([]errorGroupRow, 0, len(groups))
	// assigneeEmails is the userID→email map handed to the template so the
	// avatar helper can resolve initials AND render an email tooltip.
	assigneeEmails := map[string]string{}
	regFilter := q.Get("regression") // "", "new", "resurfaced"
	if len(groups) > 0 {
		byPID := map[domain.ProjectID][]string{}
		for _, g := range groups {
			byPID[g.ProjectID] = append(byPID[g.ProjectID], g.GroupKey)
		}
		until := time.Now().UTC()
		since := until.Add(-24 * time.Hour)
		regCutoff := until.Add(-regressionQuietWindow)
		spark := map[string][]uint32{}
		// priorEvents maps a group_key to the most recent event timestamp
		// older than the regression cutoff. Used to decide RESURFACED.
		priorEvents := map[string]time.Time{}
		for pid, keys := range byPID {
			if m, err := h.events.BucketErrorsForGroups(r.Context(), orgID, pid, keys, since, until, 24); err == nil {
				for k, v := range m {
					spark[k] = v
				}
			}
			if m, err := h.events.LastEventBeforePerGroup(r.Context(), orgID, pid, keys, regCutoff); err == nil {
				for k, v := range m {
					priorEvents[k] = v
				}
			}
		}
		// Email lookup populated lazily; reused for both the row's display
		// string and the template's AssigneeEmails map (avatar helper).
		resolveEmail := func(u *domain.UserID) string {
			if u == nil || *u == "" {
				return ""
			}
			key := string(*u)
			if e, ok := assigneeEmails[key]; ok {
				return e
			}
			user, err := h.meta.GetUserByID(r.Context(), *u)
			if err != nil || user == nil {
				assigneeEmails[key] = key
				return key
			}
			assigneeEmails[key] = user.Email
			return user.Email
		}
		for _, g := range groups {
			row := errorGroupRow{ErrorGroup: g}
			if buckets, ok := spark[g.GroupKey]; ok {
				row.Sparkline = metrics.SparklineSVGSlice(buckets, 80, 18, "#818cf8")
			}
			row.Regression = domain.ClassifyRegression(g, until, regressionQuietWindow, priorEvents[g.GroupKey])
			// Apply optional regression filter from the URL. Done client-side
			// (handler-side) because the underlying SQL doesn't model it —
			// regression is a derived attribute, not a column.
			if regFilter != "" && string(row.Regression) != regFilter {
				continue
			}
			if g.AssigneeUser != nil {
				row.AssigneeEmail = resolveEmail(g.AssigneeUser)
			}
			if g.SnoozedUntil != nil && g.SnoozedUntil.After(until) {
				row.IsSnoozed = true
			}
			rows = append(rows, row)
		}
	}

	projects, err := h.meta.ListProjects(r.Context(), orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	data := map[string]any{
		"User":           uid,
		"UserEmail":      email,
		"OrgID":          orgID,
		"Groups":         rows,
		"Projects":       projects,
		"ProjectSlugs":   ProjectSlugs(projects),
		"Q":              query.Search,
		"Status":         q.Get("status"), // raw, so the dropdown reflects what user picked
		"ProjectID":      q.Get("project"),
		"Since":          q.Get("since"),
		"Source":         query.Source,
		"Regression":     regFilter,
		"Limit":          query.Limit,
		"Offset":         query.Offset,
		"NextOffset":     query.Offset + len(groups),
		"HasNext":        len(groups) >= query.Limit,
		"AssigneeEmails": assigneeEmails,
		"Now":            time.Now().UTC(),
	}
	h.render(w, r, "errors_list", data)
}

// SetGroupStatus handles POST /groups/{group_key}/status with form field
// "status" ∈ {open, resolved, muted}. Records a timeline entry so the activity
// log on the detail page reflects the transition. Redirects to Referer or
// /errors on success.
func (h *ErrorsHandler) SetGroupStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	status := r.FormValue("status")
	switch status {
	case "open", "resolved", "muted":
	default:
		http.Error(w, "status must be open|resolved|muted", http.StatusBadRequest)
		return
	}
	groupKey := r.PathValue("group_key")
	uid, _ := auth.UserFromContext(r.Context())
	pid, prior, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	if err := h.events.UpdateGroupStatus(r.Context(), orgID, pid, groupKey, status); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := statusToTimelineKind(prior.Status, status)
	if kind != "" {
		_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, kind, &uid, nil, "", time.Now().UTC())
	}
	redirectBack(w, r, "/errors")
}

// statusToTimelineKind maps a status transition to the audit kind. Same-state
// no-ops return "" so the caller skips the timeline write.
func statusToTimelineKind(from, to string) string {
	if from == to {
		return ""
	}
	switch to {
	case "resolved":
		return domain.ErrorTimelineKindResolved
	case "muted":
		return domain.ErrorTimelineKindMuted
	case "open":
		if from == "muted" {
			return domain.ErrorTimelineKindUnmuted
		}
		return domain.ErrorTimelineKindReopened
	}
	return ""
}

// findGroup looks up a single group by (org, group_key). Used by all the
// per-group POST handlers because the URL only carries the group_key — we
// need the project_id (composite key) before we can update anything. The
// ListErrorGroups scan is bounded by org membership, so cross-tenant probes
// resolve to NotFound rather than leaking another org's project_id.
func (h *ErrorsHandler) findGroup(ctx context.Context, orgID domain.OrgID, groupKey string) (domain.ProjectID, *domain.ErrorGroup, error) {
	groups, err := h.events.ListErrorGroups(ctx, domain.ErrorGroupQuery{OrgID: orgID, Limit: 1000})
	if err != nil {
		return "", nil, err
	}
	for i := range groups {
		if groups[i].GroupKey == groupKey {
			return groups[i].ProjectID, &groups[i], nil
		}
	}
	return "", nil, domain.ErrNotFound
}

func writeErrOrNotFound(w http.ResponseWriter, err error) {
	if err == domain.ErrNotFound {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func redirectBack(w http.ResponseWriter, r *http.Request, fallback string) {
	redir := r.Header.Get("Referer")
	if redir == "" {
		redir = fallback
	}
	http.Redirect(w, r, redir, http.StatusSeeOther)
}

// atoiOr parses s as an integer and returns def on empty or parse error.
func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

// errorTimelineRow is the per-entry view-model handed to the detail template.
// User emails are resolved server-side so the template stays dumb.
type errorTimelineRow struct {
	Kind        string
	ActorEmail  string
	TargetEmail string
	Body        string
	CreatedAt   time.Time
}

// routingKeyOption is the routing-key dropdown view-model.
type routingKeyOption struct {
	ID         domain.RoutingKeyID
	Name       string
	IsSelected bool
}

func (h *ErrorsHandler) GroupDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	groupKey := r.PathValue("group_key")
	pid, found, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	// The URL names a group, not a project, so ChromeMiddleware had nothing to
	// refuse on — check ownership now that findGroup has told us the project.
	if DenyHiddenProject(w, r.Context(), pid) {
		return
	}
	events, err := h.events.ListErrorEvents(r.Context(), domain.ErrorEventQuery{
		OrgID: orgID, ProjectID: pid, GroupKey: groupKey, Limit: 25,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	inAppOnly := r.URL.Query().Get("inapp") == "1"
	if inAppOnly {
		for i := range events {
			filtered := events[i].StackTrace[:0]
			for _, f := range events[i].StackTrace {
				if f.InApp {
					filtered = append(filtered, f)
				}
			}
			events[i].StackTrace = filtered
		}
	}

	// Org members for the assignee dropdown. Resolve emails for the dropdown
	// AND for the timeline using the same cache so a 50-entry timeline doesn't
	// re-query the same user 50 times.
	emailCache := map[domain.UserID]string{}
	resolveEmail := func(u *domain.UserID) string {
		if u == nil || *u == "" {
			return ""
		}
		if e, ok := emailCache[*u]; ok {
			return e
		}
		user, err := h.meta.GetUserByID(r.Context(), *u)
		if err != nil || user == nil {
			emailCache[*u] = string(*u)
			return string(*u)
		}
		emailCache[*u] = user.Email
		return user.Email
	}
	assigneeOpts, _ := h.orgAssigneeOptions(r.Context(), orgID)
	if found.AssigneeUser != nil {
		for i := range assigneeOpts {
			if assigneeOpts[i].UserID == *found.AssigneeUser {
				assigneeOpts[i].IsSelected = true
				// Warm the cache so the timeline lookup is free.
				emailCache[assigneeOpts[i].UserID] = assigneeOpts[i].Email
				break
			}
		}
	}
	hasAssignee := found.AssigneeUser != nil
	assigneeEmail := ""
	if hasAssignee {
		assigneeEmail = resolveEmail(found.AssigneeUser)
	}

	// Routing keys for the per-group alert rule dropdown. Empty selection
	// means "use project default".
	keys, _ := h.meta.ListRoutingKeys(r.Context(), orgID, pid)
	rkOpts := make([]routingKeyOption, 0, len(keys))
	for _, k := range keys {
		if k.RevokedAt != nil {
			continue // never offer revoked keys
		}
		opt := routingKeyOption{ID: k.ID, Name: k.Name}
		if found.AlertRoutingKeyID != nil && *found.AlertRoutingKeyID == k.ID {
			opt.IsSelected = true
		}
		rkOpts = append(rkOpts, opt)
	}

	// Timeline (newest-first).
	tlEntries, _ := h.events.ListErrorTimeline(r.Context(), orgID, pid, groupKey, 50)
	tlRows := make([]errorTimelineRow, 0, len(tlEntries))
	for _, e := range tlEntries {
		tlRows = append(tlRows, errorTimelineRow{
			Kind:        e.Kind,
			ActorEmail:  resolveEmail(e.ActorID),
			TargetEmail: resolveEmail(e.TargetID),
			Body:        e.Body,
			CreatedAt:   e.CreatedAt,
		})
	}

	// Back link: prefer the project the group belongs to so navigation
	// "project → error → back" lands on the project, not the global list.
	// Referer is consulted only to disambiguate "/projects/X/warroom" vs
	// "/errors?project=X" — both are valid project-scoped landing pages.
	backHref, backLabel := backLinkFor(r, pid, h.meta)

	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	now := time.Now().UTC()
	isSnoozed := found.SnoozedUntil != nil && found.SnoozedUntil.After(now)
	// AssigneeEmails map for the avatar helper used in templates.
	assigneeEmails := make(map[string]string, len(emailCache))
	for k, v := range emailCache {
		assigneeEmails[string(k)] = v
	}
	data := map[string]any{
		"User":            uid,
		"UserEmail":       email,
		"OrgID":           orgID,
		"ChromeProjectID": pid,
		"Group":           found,
		"Events":          events,
		"InAppOnly":       inAppOnly,
		"AssigneeOpts":    assigneeOpts,
		"AssigneeEmail":   assigneeEmail,
		"AssigneeEmails":  assigneeEmails,
		"HasAssignee":     hasAssignee,
		"RoutingKeys":     rkOpts,
		"Timeline":        tlRows,
		"BackHref":        backHref,
		"BackLabel":       backLabel,
		"IsSnoozed":       isSnoozed,
		"Now":             now,
	}
	h.render(w, r, "error_detail", data)
}

// backLinkFor picks the destination of the "← back" link on the error detail
// page. Priority:
//  1. If Referer points at the project's warroom or a project-filtered errors
//     page for THIS group's project, use that exactly (preserves filters).
//  2. Otherwise default to /errors?project={id} — predictable and still
//     project-scoped, fixing the "back from /groups/X dumps to global list" bug.
//  3. If the project can't be loaded, fall back to /errors.
func backLinkFor(r *http.Request, pid domain.ProjectID, meta ErrorsMetaStore) (string, string) {
	projName := string(pid)
	if p, err := meta.GetProject(r.Context(), mustOrg(r), pid); err == nil && p != nil && p.Name != "" {
		projName = p.Name
	}
	ref := r.Header.Get("Referer")
	if ref != "" {
		// Trust referer only when it points back into this org's project view.
		// We don't parse the URL — string match is sufficient and avoids a
		// dependency on the public hostname.
		warroomFrag := "/projects/" + string(pid) + "/warroom"
		errorsFrag := "/errors?project=" + string(pid)
		if strings.Contains(ref, warroomFrag) {
			return warroomFrag, "back to " + projName
		}
		if strings.Contains(ref, errorsFrag) {
			return ref[strings.Index(ref, "/errors"):], "back to errors · " + projName
		}
	}
	return "/errors?project=" + string(pid), "back to errors · " + projName
}

func mustOrg(r *http.Request) domain.OrgID {
	o, _ := auth.ActiveOrgFromContext(r.Context())
	return o
}

func (h *ErrorsHandler) orgAssigneeOptions(ctx context.Context, orgID domain.OrgID) ([]assigneeOption, error) {
	memberships, err := h.meta.ListMembershipsForOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]assigneeOption, 0, len(memberships))
	for _, m := range memberships {
		u, err := h.meta.GetUserByID(ctx, m.UserID)
		if err != nil || u == nil {
			continue
		}
		out = append(out, assigneeOption{UserID: m.UserID, Email: u.Email})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

// Assign handles POST /groups/{group_key}/assign. user_id="" is the unassign
// path; the dedicated /unassign route is kept too for symmetry with alerts.
// Tenant isolation: target must be a member of the active org.
func (h *ErrorsHandler) Assign(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, _, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	raw := strings.TrimSpace(r.FormValue("user_id"))
	var target *domain.UserID
	if raw != "" {
		t := domain.UserID(raw)
		ok, err := h.meta.IsOrgMember(r.Context(), orgID, t)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "user not in org", http.StatusBadRequest)
			return
		}
		target = &t
	}
	if err := h.events.SetGroupAssignee(r.Context(), orgID, pid, groupKey, target); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := domain.ErrorTimelineKindAssigned
	if target == nil {
		kind = domain.ErrorTimelineKindUnassigned
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, kind, &uid, target, "", time.Now().UTC())
	redirectBack(w, r, "/groups/"+groupKey)
}

// Unassign handles POST /groups/{group_key}/unassign.
func (h *ErrorsHandler) Unassign(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, prior, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	if err := h.events.SetGroupAssignee(r.Context(), orgID, pid, groupKey, nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, domain.ErrorTimelineKindUnassigned, &uid, prior.AssigneeUser, "", time.Now().UTC())
	redirectBack(w, r, "/groups/"+groupKey)
}

// Snooze handles POST /groups/{group_key}/snooze. Accepts either
//
//	duration=1h|24h|7d   (relative; computed against time.Now)
//	until=2026-05-20T08:00:00Z   (absolute ISO 8601, custom picker)
//
// One of the two is required. Past timestamps are rejected.
func (h *ErrorsHandler) Snooze(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, _, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	now := time.Now().UTC()
	var until time.Time
	var body string
	if dur := r.FormValue("duration"); dur != "" {
		// Whitelist of pre-set durations so a malicious POST can't pin a group
		// silent for a century. "Custom" goes through `until=` instead.
		switch dur {
		case "1h":
			until = now.Add(1 * time.Hour)
		case "24h":
			until = now.Add(24 * time.Hour)
		case "7d":
			until = now.Add(7 * 24 * time.Hour)
		default:
			http.Error(w, "duration must be 1h|24h|7d", http.StatusBadRequest)
			return
		}
		body = dur
	} else if absStr := r.FormValue("until"); absStr != "" {
		t, err := time.Parse(time.RFC3339, absStr)
		if err != nil {
			http.Error(w, "until must be RFC3339", http.StatusBadRequest)
			return
		}
		if !t.After(now) {
			http.Error(w, "until must be in the future", http.StatusBadRequest)
			return
		}
		// Hard cap at 90 days. Anything longer is "ignore forever" territory
		// and should use the mute action instead.
		if t.After(now.Add(90 * 24 * time.Hour)) {
			http.Error(w, "snooze max is 90d; use mute for forever", http.StatusBadRequest)
			return
		}
		until = t.UTC()
		body = until.Format(time.RFC3339)
	} else {
		http.Error(w, "missing duration or until", http.StatusBadRequest)
		return
	}
	if err := h.events.SetGroupSnooze(r.Context(), orgID, pid, groupKey, &until); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, domain.ErrorTimelineKindSnoozed, &uid, nil, body, now)
	redirectBack(w, r, "/groups/"+groupKey)
}

// Unsnooze clears snoozed_until.
func (h *ErrorsHandler) Unsnooze(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, _, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	if err := h.events.SetGroupSnooze(r.Context(), orgID, pid, groupKey, nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, domain.ErrorTimelineKindUnsnoozed, &uid, nil, "", time.Now().UTC())
	redirectBack(w, r, "/groups/"+groupKey)
}

// Link sets or clears the issue URL. http/https only.
func (h *ErrorsHandler) Link(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, _, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	raw := strings.TrimSpace(r.FormValue("url"))
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			http.Error(w, "invalid url", http.StatusBadRequest)
			return
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			http.Error(w, "url scheme must be http or https", http.StatusBadRequest)
			return
		}
	}
	if err := h.events.SetGroupIssueURL(r.Context(), orgID, pid, groupKey, raw); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := domain.ErrorTimelineKindLinkSet
	if raw == "" {
		kind = domain.ErrorTimelineKindLinkCleared
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, kind, &uid, nil, raw, time.Now().UTC())
	redirectBack(w, r, "/groups/"+groupKey)
}

// AlertRule sets the per-group alert threshold. Requires both threshold and
// window_minutes; routing_key_id is optional (empty = use project default).
func (h *ErrorsHandler) AlertRule(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, _, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	threshold, err := strconv.Atoi(strings.TrimSpace(r.FormValue("threshold")))
	if err != nil || threshold <= 0 {
		http.Error(w, "threshold must be a positive integer", http.StatusBadRequest)
		return
	}
	window, err := strconv.Atoi(strings.TrimSpace(r.FormValue("window_minutes")))
	if err != nil || window < 1 || window > 1440 {
		http.Error(w, "window_minutes must be between 1 and 1440", http.StatusBadRequest)
		return
	}
	var rkPtr *domain.RoutingKeyID
	if rk := strings.TrimSpace(r.FormValue("routing_key_id")); rk != "" {
		// Sanity-check the key belongs to this project (so a tenant can't
		// arm a rule that points at another project's routing key).
		keys, err := h.meta.ListRoutingKeys(r.Context(), orgID, pid)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		found := false
		for _, k := range keys {
			if string(k.ID) == rk && k.RevokedAt == nil {
				found = true
				break
			}
		}
		if !found {
			http.Error(w, "unknown routing key", http.StatusBadRequest)
			return
		}
		id := domain.RoutingKeyID(rk)
		rkPtr = &id
	}
	if err := h.events.SetGroupAlertRule(r.Context(), orgID, pid, groupKey, &threshold, &window, rkPtr); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body := fmt.Sprintf("T=%d W=%dm", threshold, window)
	if rkPtr != nil {
		body += " rk=" + string(*rkPtr)
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, domain.ErrorTimelineKindRuleSet, &uid, nil, body, time.Now().UTC())
	redirectBack(w, r, "/groups/"+groupKey)
}

// ClearAlertRule wipes the three rule columns.
func (h *ErrorsHandler) ClearAlertRule(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	groupKey := r.PathValue("group_key")
	pid, _, err := h.findGroup(r.Context(), orgID, groupKey)
	if err != nil {
		writeErrOrNotFound(w, err)
		return
	}
	if err := h.events.SetGroupAlertRule(r.Context(), orgID, pid, groupKey, nil, nil, nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.events.RecordErrorTimeline(r.Context(), orgID, pid, groupKey, domain.ErrorTimelineKindRuleCleared, &uid, nil, "", time.Now().UTC())
	redirectBack(w, r, "/groups/"+groupKey)
}

func (h *ErrorsHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	tmpl, ok := h.templates[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}
