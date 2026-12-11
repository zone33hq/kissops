// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/plan"
)

// timelineRow is the per-entry view-model handed to the detail template.
// We resolve user emails server-side so the template stays dumb.
type timelineRow struct {
	Kind        string
	ActorEmail  string
	TargetEmail string
	Body        string
	CreatedAt   time.Time
}

type assigneeOption struct {
	UserID     domain.UserID
	Email      string
	IsSelected bool // true → this is the alert's current assignee; <option> gets selected attr
}

// Detail renders /alerts/{id}. No age gate: a Slack/email link must always
// resolve, regardless of the org's plan or the alert's last_fired_at.
func (h *AlertsHandler) Detail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	id := domain.AlertID(r.PathValue("id"))

	alert, err := h.meta.GetAlert(r.Context(), orgID, id)
	if err != nil {
		http.Error(w, "alert not found", http.StatusNotFound)
		return
	}
	// The URL names an alert, not a project. Same reasoning as the group
	// detail page: resolve first, then check who may see the owning project.
	if DenyHiddenProject(w, r.Context(), alert.ProjectID) {
		return
	}
	org, _ := h.meta.GetOrg(r.Context(), orgID)
	canSeeFull := plan.CanSeeFullTimeline(org)
	canComment := plan.CanComment(org)

	kinds := plan.VisibleTimelineKinds(org)
	entries, err := h.meta.ListAlertTimeline(r.Context(), orgID, id, kinds)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Resolve actor/target emails. N+1 is fine; timelines are short.
	rows := make([]timelineRow, 0, len(entries))
	emailCache := map[domain.UserID]string{}
	resolve := func(u *domain.UserID) string {
		if u == nil {
			return ""
		}
		if e, ok := emailCache[*u]; ok {
			return e
		}
		user, err := h.meta.GetUserByID(r.Context(), *u)
		if err != nil || user == nil {
			emailCache[*u] = string(*u) // fallback to ID
			return string(*u)
		}
		emailCache[*u] = user.Email
		return user.Email
	}
	for _, e := range entries {
		rows = append(rows, timelineRow{
			Kind:        e.Kind,
			ActorEmail:  resolve(e.ActorID),
			TargetEmail: resolve(e.TargetID),
			Body:        e.Body,
			CreatedAt:   e.CreatedAt,
		})
	}

	// Org members for the assignee dropdown. Pre-mark the alert's current
	// assignee with IsSelected so the template renders the `selected` attr
	// reliably — comparing a *UserID inside the template via printf "%s"
	// produces "%!s(*domain.UserID=…)" and never matches.
	options, err := orgAssigneeOptions(r, h.meta, orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	assigneeID := ""
	hasAssignee := false
	if alert.AssignedTo != nil && *alert.AssignedTo != "" {
		assigneeID = string(*alert.AssignedTo)
		hasAssignee = true
		for i := range options {
			if string(options[i].UserID) == assigneeID {
				options[i].IsSelected = true
				break
			}
		}
	}

	// Current assignee email (if any), for display.
	assigneeEmail := ""
	if hasAssignee {
		assigneeEmail = resolve(alert.AssignedTo)
	}

	data := map[string]any{
		"User":            uid,
		"UserEmail":       email,
		"OrgID":           orgID,
		"ChromeProjectID": alert.ProjectID,
		"Alert":           alert,
		"Timeline":        rows,
		"AssigneeEmail":   assigneeEmail,
		"AssigneeID":      assigneeID,
		"HasAssignee":     hasAssignee,
		"AssigneeOpts":    options,
		"CanSeeFull":      canSeeFull,
		"CanComment":      canComment,
		"PayloadPretty":   prettyJSON(alert.Payload),
	}

	tmpl, ok2 := h.tmpl["alert_detail"]
	if !ok2 {
		http.Error(w, "template not found: alert_detail", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

// Assign handles POST /alerts/{id}/assign. Tenant-scoped: the requested
// user_id MUST belong to the same org as the alert. The FK alone is not
// enough — an attacker could POST any user_id otherwise.
func (h *AlertsHandler) Assign(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := domain.AlertID(r.PathValue("id"))

	target := domain.UserID(strings.TrimSpace(r.FormValue("user_id")))
	if target == "" {
		http.Error(w, "missing user_id", http.StatusBadRequest)
		return
	}
	ok, err := h.meta.IsOrgMember(r.Context(), orgID, target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "user not in org", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	if err := h.meta.AssignAlert(r.Context(), orgID, id, &target); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.meta.RecordTimeline(r.Context(), id, orgID, domain.TimelineKindAssigned, &uid, &target, "", now)
	http.Redirect(w, r, "/alerts/"+string(id), http.StatusSeeOther)
}

// Unassign clears alerts.assigned_to.
func (h *AlertsHandler) Unassign(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := domain.AlertID(r.PathValue("id"))
	now := time.Now().UTC()
	// Read prior assignee so the timeline shows who was removed.
	prior, _ := h.meta.GetAlert(r.Context(), orgID, id)
	if err := h.meta.AssignAlert(r.Context(), orgID, id, nil); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var target *domain.UserID
	if prior != nil {
		target = prior.AssignedTo
	}
	_ = h.meta.RecordTimeline(r.Context(), id, orgID, domain.TimelineKindUnassigned, &uid, target, "", now)
	http.Redirect(w, r, "/alerts/"+string(id), http.StatusSeeOther)
}

// Link sets or clears the per-alert incident URL.
func (h *AlertsHandler) Link(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := domain.AlertID(r.PathValue("id"))
	raw := strings.TrimSpace(r.FormValue("url"))
	if raw != "" {
		// Reject obviously broken URLs; leave the rest to the browser.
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
	now := time.Now().UTC()
	if err := h.meta.SetAlertLink(r.Context(), orgID, id, raw); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := domain.TimelineKindLinkSet
	if raw == "" {
		kind = domain.TimelineKindLinkCleared
	}
	_ = h.meta.RecordTimeline(r.Context(), id, orgID, kind, &uid, nil, raw, now)
	http.Redirect(w, r, "/alerts/"+string(id), http.StatusSeeOther)
}

// Comment posts a user comment to the timeline. Gated on saas_pro.
func (h *AlertsHandler) Comment(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := domain.AlertID(r.PathValue("id"))

	org, _ := h.meta.GetOrg(r.Context(), orgID)
	if !plan.CanComment(org) {
		plan.WriteUpgradeRequired(w, r, "comments")
		return
	}
	body := strings.TrimSpace(r.FormValue("body"))
	if body == "" {
		http.Error(w, "empty comment", http.StatusBadRequest)
		return
	}
	if len(body) > 4000 {
		body = body[:4000]
	}
	now := time.Now().UTC()
	if err := h.meta.RecordTimeline(r.Context(), id, orgID, domain.TimelineKindCommented, &uid, nil, body, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/alerts/"+string(id), http.StatusSeeOther)
}

// BulkAck transitions a batch of open alerts to acked. Pro-gated.
func (h *AlertsHandler) BulkAck(w http.ResponseWriter, r *http.Request) {
	h.bulkStatus(w, r, []string{"open"}, "acked", "")
}

// BulkResolve transitions a batch of open|acked alerts to resolved. Pro-gated.
func (h *AlertsHandler) BulkResolve(w http.ResponseWriter, r *http.Request) {
	h.bulkStatus(w, r, []string{"open", "acked"}, "resolved", "manual")
}

func (h *AlertsHandler) bulkStatus(w http.ResponseWriter, r *http.Request, fromStates []string, toState, reason string) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())

	org, _ := h.meta.GetOrg(r.Context(), orgID)
	if !plan.CanBulkAction(org) {
		plan.WriteUpgradeRequired(w, r, "bulk actions")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rawIDs := r.Form["alert_ids"]
	ids := make([]domain.AlertID, 0, len(rawIDs))
	for _, s := range rawIDs {
		if s != "" {
			ids = append(ids, domain.AlertID(s))
		}
	}
	if len(ids) == 0 {
		http.Redirect(w, r, "/alerts", http.StatusSeeOther)
		return
	}
	now := time.Now().UTC()
	transitioned, err := h.meta.BulkUpdateStatus(r.Context(), orgID, ids, fromStates, toState, uid, now, reason)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := domain.TimelineKindAcked
	if toState == "resolved" {
		kind = domain.TimelineKindResolved
	}
	for _, id := range transitioned {
		_ = h.meta.RecordTimeline(r.Context(), id, orgID, kind, &uid, nil, reason, now)
	}
	http.Redirect(w, r, "/alerts", http.StatusSeeOther)
}

// BulkAssign sets assigned_to for many alerts. Tenant-scoped. Pro-gated.
func (h *AlertsHandler) BulkAssign(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())

	org, _ := h.meta.GetOrg(r.Context(), orgID)
	if !plan.CanBulkAction(org) {
		plan.WriteUpgradeRequired(w, r, "bulk actions")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rawIDs := r.Form["alert_ids"]
	if len(rawIDs) == 0 {
		http.Redirect(w, r, "/alerts", http.StatusSeeOther)
		return
	}
	var target *domain.UserID
	if v := strings.TrimSpace(r.FormValue("user_id")); v != "" {
		u := domain.UserID(v)
		ok, err := h.meta.IsOrgMember(r.Context(), orgID, u)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "user not in org", http.StatusBadRequest)
			return
		}
		target = &u
	}
	ids := make([]domain.AlertID, 0, len(rawIDs))
	for _, s := range rawIDs {
		if s != "" {
			ids = append(ids, domain.AlertID(s))
		}
	}
	now := time.Now().UTC()
	changed, err := h.meta.BulkAssign(r.Context(), orgID, ids, target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := domain.TimelineKindAssigned
	if target == nil {
		kind = domain.TimelineKindUnassigned
	}
	for _, id := range changed {
		_ = h.meta.RecordTimeline(r.Context(), id, orgID, kind, &uid, target, "", now)
	}
	http.Redirect(w, r, "/alerts", http.StatusSeeOther)
}

// orgAssigneeOptions returns active org members sorted by email, for the
// assignee dropdown on the detail page.
func orgAssigneeOptions(r *http.Request, meta domain.MetaStore, orgID domain.OrgID) ([]assigneeOption, error) {
	memberships, err := meta.ListMembershipsForOrg(r.Context(), orgID)
	if err != nil {
		return nil, err
	}
	out := make([]assigneeOption, 0, len(memberships))
	for _, m := range memberships {
		u, err := meta.GetUserByID(r.Context(), m.UserID)
		if err != nil || u == nil {
			continue
		}
		out = append(out, assigneeOption{UserID: m.UserID, Email: u.Email})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

// prettyJSON re-formats a JSON byte slice with two-space indentation. Returns
// the original on parse failure (e.g. if a trigger source stored non-JSON).
func prettyJSON(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimSpace(b), "", "  "); err != nil {
		return string(b)
	}
	return buf.String()
}
