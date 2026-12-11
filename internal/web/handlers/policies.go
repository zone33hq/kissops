// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// PoliciesMetaStore is the narrow interface the policies handler needs.
type PoliciesMetaStore interface {
	ListEscalationPolicies(ctx context.Context, orgID domain.OrgID) ([]domain.EscalationPolicy, error)
	GetEscalationPolicy(ctx context.Context, orgID domain.OrgID, id domain.EscalationPolicyID) (*domain.EscalationPolicy, error)
	UpsertEscalationPolicy(ctx context.Context, p *domain.EscalationPolicy) error
	DeleteEscalationPolicy(ctx context.Context, orgID domain.OrgID, id domain.EscalationPolicyID) error
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
	GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error)
	ListNotificationChannels(ctx context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error)
	// Rotation picker on the stage editor.
	ListRotations(ctx context.Context, orgID domain.OrgID) ([]domain.Rotation, error)
}

// PoliciesHandler serves /policies and /policies/{id}/edit.
type PoliciesHandler struct {
	meta PoliciesMetaStore
	tmpl map[string]*template.Template
}

func NewPoliciesHandler(meta PoliciesMetaStore, tmpl map[string]*template.Template) *PoliciesHandler {
	return &PoliciesHandler{meta: meta, tmpl: tmpl}
}

// --- view model types ---

type stageSummaryRow struct {
	DelayMinutes   int
	TargetsPreview string
}

type policyListRow struct {
	ID            domain.EscalationPolicyID
	Name          string
	IsDefault     bool
	StageSummary  []stageSummaryRow // up to 3 rows shown
	OverflowCount int               // stages beyond the 3 shown
	StageCount    int
}

// stageVM is the view model for one stage inside the editor.
type stageVM struct {
	DelayMinutes int
	UserIDSet    map[domain.UserID]bool
	ChannelIDSet map[domain.NotificationChannelID]bool
	// OnCallTargets are pre-flattened to (RotationID, Offset) tuples for the
	// editor — the template renders one <select> + offset radio per existing
	// target plus an "add target" row. Order is preserved on save.
	OnCallTargets []domain.OnCallTarget
	// MinSeverity is the severity gate: the stage only fires for alerts with
	// severity >= MinSeverity. Empty string means "use the back-compat default
	// (warning)" — see domain.EscalationStage.EffectiveMinSeverity.
	MinSeverity domain.AlertSeverity
}

// rotationVM is one row in the Rotation selector inside a stage.
type rotationVM struct {
	ID   domain.RotationID
	Name string
}

// memberVM is one row in the Users checklist.
type memberVM struct {
	UserID domain.UserID
	Email  string
}

// channelVM is one row in the Channels checklist.
type channelVM struct {
	ID   domain.NotificationChannelID
	Name string
	Kind domain.NotificationKind
}

// policyVM is the editor's top-level view model.
type policyVM struct {
	ID        domain.EscalationPolicyID
	Name      string
	IsDefault bool
	Stages    []stageVM
}

// --- helpers ---

// fetchOrgContext loads members (with emails) and channels for an org once.
func (h *PoliciesHandler) fetchOrgContext(ctx context.Context, orgID domain.OrgID) ([]memberVM, []channelVM, error) {
	memberships, err := h.meta.ListMembershipsForOrg(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	var members []memberVM
	for _, m := range memberships {
		u, err := h.meta.GetUserByID(ctx, m.UserID)
		if err != nil {
			continue
		}
		members = append(members, memberVM{UserID: m.UserID, Email: u.Email})
	}

	channels, err := h.meta.ListNotificationChannels(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	var cvms []channelVM
	for _, c := range channels {
		cvms = append(cvms, channelVM{ID: c.ID, Name: c.Name, Kind: c.Kind})
	}
	return members, cvms, nil
}

// fetchRotationOptions returns the rotation picker rows for the stage editor.
// Errors are swallowed (returning nil) so a transient rotation-store failure
// doesn't take down the policy editor — the worst case is the picker is empty.
func (h *PoliciesHandler) fetchRotationOptions(ctx context.Context, orgID domain.OrgID) []rotationVM {
	rots, err := h.meta.ListRotations(ctx, orgID)
	if err != nil {
		return nil
	}
	out := make([]rotationVM, 0, len(rots))
	for _, r := range rots {
		out = append(out, rotationVM{ID: r.ID, Name: r.Name})
	}
	return out
}

// buildStageSummaries constructs the list-page stage summaries for one policy.
func buildStageSummaries(policy domain.EscalationPolicy, members []memberVM, channels []channelVM) []stageSummaryRow {
	// Build lookup maps.
	userEmail := make(map[domain.UserID]string, len(members))
	for _, m := range members {
		parts := strings.SplitN(m.Email, "@", 2)
		userEmail[m.UserID] = parts[0] // local-part only
	}
	chanName := make(map[domain.NotificationChannelID]string, len(channels))
	for _, c := range channels {
		chanName[c.ID] = c.Name
	}

	maxShow := 3
	if len(policy.Stages) < maxShow {
		maxShow = len(policy.Stages)
	}
	rows := make([]stageSummaryRow, maxShow)
	for i := 0; i < maxShow; i++ {
		st := policy.Stages[i]
		var names []string
		for _, uid := range st.UserIDs {
			if n, ok := userEmail[uid]; ok {
				names = append(names, n)
			} else {
				names = append(names, string(uid))
			}
		}
		for _, cid := range st.ChannelIDs {
			if n, ok := chanName[cid]; ok {
				names = append(names, "#"+n)
			} else {
				names = append(names, string(cid))
			}
		}
		preview := strings.Join(names, ", ")
		const maxLen = 30
		if len(preview) > maxLen {
			preview = preview[:maxLen] + "…"
		}
		if preview == "" {
			preview = "(no targets)"
		}
		rows[i] = stageSummaryRow{
			DelayMinutes:   st.DelaySeconds / 60,
			TargetsPreview: preview,
		}
	}
	return rows
}

// buildPolicyVM converts a domain.EscalationPolicy into the editor view model.
func buildPolicyVM(p domain.EscalationPolicy) policyVM {
	stages := make([]stageVM, len(p.Stages))
	for i, st := range p.Stages {
		uids := make(map[domain.UserID]bool, len(st.UserIDs))
		for _, id := range st.UserIDs {
			uids[id] = true
		}
		cids := make(map[domain.NotificationChannelID]bool, len(st.ChannelIDs))
		for _, id := range st.ChannelIDs {
			cids[id] = true
		}
		// Copy OnCallTargets verbatim (order matters for round-tripping).
		var ocs []domain.OnCallTarget
		if len(st.OnCallTargets) > 0 {
			ocs = make([]domain.OnCallTarget, len(st.OnCallTargets))
			copy(ocs, st.OnCallTargets)
		}
		stages[i] = stageVM{
			DelayMinutes:  st.DelaySeconds / 60,
			UserIDSet:     uids,
			ChannelIDSet:  cids,
			OnCallTargets: ocs,
			MinSeverity:   st.EffectiveMinSeverity(),
		}
	}
	return policyVM{
		ID:        p.ID,
		Name:      p.Name,
		IsDefault: p.IsDefault,
		Stages:    stages,
	}
}

// parseStagesFromForm reconstructs []stageVM from the POST form.
// It looks for keys stages[N].delay_minutes, stages[N].user_ids, stages[N].channel_ids.
func parseStagesFromForm(r *http.Request) []stageVM {
	// Collect all stage indices.
	idxSet := make(map[int]bool)
	for key := range r.Form {
		if strings.HasPrefix(key, "stages[") {
			end := strings.Index(key, "]")
			if end < 0 {
				continue
			}
			n, err := strconv.Atoi(key[7:end])
			if err == nil {
				idxSet[n] = true
			}
		}
	}
	indices := make([]int, 0, len(idxSet))
	for n := range idxSet {
		indices = append(indices, n)
	}
	sort.Ints(indices)

	stages := make([]stageVM, len(indices))
	for si, n := range indices {
		dm, _ := strconv.Atoi(r.FormValue("stages[" + strconv.Itoa(n) + "].delay_minutes"))
		if dm < 0 {
			dm = 0
		}
		if dm > 1440 {
			dm = 1440
		}
		userIDs := r.Form["stages["+strconv.Itoa(n)+"].user_ids"]
		channelIDs := r.Form["stages["+strconv.Itoa(n)+"].channel_ids"]

		uids := make(map[domain.UserID]bool, len(userIDs))
		for _, id := range userIDs {
			uids[domain.UserID(id)] = true
		}
		cids := make(map[domain.NotificationChannelID]bool, len(channelIDs))
		for _, id := range channelIDs {
			cids[domain.NotificationChannelID(id)] = true
		}

		// On-call targets arrive as two parallel arrays so the form posts
		// don't need bracketed nested indexing: stages[N].on_call_rotation_ids
		// and stages[N].on_call_offsets. Empty rotation IDs are dropped.
		rotIDs := r.Form["stages["+strconv.Itoa(n)+"].on_call_rotation_ids"]
		offsets := r.Form["stages["+strconv.Itoa(n)+"].on_call_offsets"]
		var ocs []domain.OnCallTarget
		for i, rid := range rotIDs {
			rid = strings.TrimSpace(rid)
			if rid == "" {
				continue
			}
			off := 0
			if i < len(offsets) {
				if v, err := strconv.Atoi(offsets[i]); err == nil {
					off = v
				}
			}
			if off < 0 || off > 9 {
				off = 0
			}
			ocs = append(ocs, domain.OnCallTarget{RotationID: domain.RotationID(rid), Offset: off})
		}

		minSev := domain.AlertSeverity(strings.TrimSpace(r.FormValue("stages[" + strconv.Itoa(n) + "].min_severity")))
		switch minSev {
		case domain.SeverityInfo, domain.SeverityWarning, domain.SeverityError, domain.SeverityCritical:
			// accepted
		default:
			minSev = domain.SeverityWarning
		}

		stages[si] = stageVM{
			DelayMinutes:  dm,
			UserIDSet:     uids,
			ChannelIDSet:  cids,
			OnCallTargets: ocs,
			MinSeverity:   minSev,
		}
	}
	return stages
}

// stagesToDomain converts []stageVM back to []domain.EscalationStage.
func stagesToDomain(vms []stageVM) []domain.EscalationStage {
	out := make([]domain.EscalationStage, len(vms))
	for i, vm := range vms {
		var userIDs []domain.UserID
		for id := range vm.UserIDSet {
			userIDs = append(userIDs, id)
		}
		sort.Slice(userIDs, func(a, b int) bool { return userIDs[a] < userIDs[b] })

		var channelIDs []domain.NotificationChannelID
		for id := range vm.ChannelIDSet {
			channelIDs = append(channelIDs, id)
		}
		sort.Slice(channelIDs, func(a, b int) bool { return channelIDs[a] < channelIDs[b] })

		out[i] = domain.EscalationStage{
			DelaySeconds:  vm.DelayMinutes * 60,
			UserIDs:       userIDs,
			ChannelIDs:    channelIDs,
			OnCallTargets: vm.OnCallTargets,
			MinSeverity:   vm.MinSeverity,
		}
	}
	return out
}

// --- shared save validation ---

// Sentinel/typed errors returned by validatePolicy. The HTML editor's Save
// handler maps these back to its own pre-existing wording via
// policySaveErrorMessage; the JSON API (policies_api.go) surfaces
// err.Error() directly, since it has no legacy copy to preserve.
var (
	errPolicyNameRequired = errors.New("name is required")
	errPolicyNoStages     = errors.New("policy must have at least one stage")
)

// errStageDelayRange reports which 0-based stage index failed the delay
// bound.
type errStageDelayRange struct{ Index int }

func (e errStageDelayRange) Error() string {
	return fmt.Sprintf("stage %d: delay_seconds must be between 0 and 86400", e.Index+1)
}

// validatePolicy checks the invariants shared by the HTML policy editor and
// the JSON API: a name, at least one stage, and every stage's DelaySeconds
// within [0, 86400] seconds (0..1440 minutes -- the HTML editor's own bound,
// expressed here in the domain's native unit). Extracted from the HTML
// Save handler's "save" action so both surfaces enforce one set of rules.
func validatePolicy(name string, stages []domain.EscalationStage) error {
	if strings.TrimSpace(name) == "" {
		return errPolicyNameRequired
	}
	if len(stages) == 0 {
		return errPolicyNoStages
	}
	for i, st := range stages {
		if st.DelaySeconds < 0 || st.DelaySeconds > 86400 {
			return errStageDelayRange{Index: i}
		}
	}
	return nil
}

// policySaveErrorMessage maps a validatePolicy error back to the HTML
// editor's original wording -- unchanged by the extraction above.
func policySaveErrorMessage(err error) string {
	switch {
	case errors.Is(err, errPolicyNameRequired):
		return "Policy name is required."
	case errors.Is(err, errPolicyNoStages):
		return "A policy must have at least one stage."
	default:
		var de errStageDelayRange
		if errors.As(err, &de) {
			return "Stage " + strconv.Itoa(de.Index+1) + ": delay must be between 0 and 1440 minutes."
		}
		return err.Error()
	}
}

// --- Handlers ---

// List handles GET /policies.
func (h *PoliciesHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	policies, err := h.meta.ListEscalationPolicies(r.Context(), orgID)
	if err != nil {
		http.Error(w, "list policies: "+err.Error(), http.StatusInternalServerError)
		return
	}

	members, channels, err := h.fetchOrgContext(r.Context(), orgID)
	if err != nil {
		http.Error(w, "fetch org context: "+err.Error(), http.StatusInternalServerError)
		return
	}

	rows := make([]policyListRow, len(policies))
	for i, p := range policies {
		summaries := buildStageSummaries(p, members, channels)
		overflow := len(p.Stages) - len(summaries)
		rows[i] = policyListRow{
			ID:            p.ID,
			Name:          p.Name,
			IsDefault:     p.IsDefault,
			StageSummary:  summaries,
			OverflowCount: overflow,
			StageCount:    len(p.Stages),
		}
	}

	h.render(w, r, "policies_list", map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Policies":  rows,
	})
}

// New handles GET /policies/new.
func (h *PoliciesHandler) New(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	members, channels, err := h.fetchOrgContext(r.Context(), orgID)
	if err != nil {
		http.Error(w, "fetch org context: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rotations := h.fetchRotationOptions(r.Context(), orgID)

	pol := policyVM{
		ID:   domain.EscalationPolicyID("pol_" + randID(12)),
		Name: "",
		Stages: []stageVM{
			{DelayMinutes: 0, UserIDSet: map[domain.UserID]bool{}, ChannelIDSet: map[domain.NotificationChannelID]bool{}, MinSeverity: domain.SeverityWarning},
		},
	}

	h.render(w, r, "policy_edit", map[string]any{
		"User":                 uid,
		"UserEmail":            email,
		"OrgID":                orgID,
		"Policy":               pol,
		"Members":              members,
		"Channels":             channels,
		"Rotations":            rotations,
		"IsNew":                true,
		"DisableDefaultToggle": false,
		"Error":                "",
	})
}

// Edit handles GET /policies/{id}/edit.
func (h *PoliciesHandler) Edit(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	id := domain.EscalationPolicyID(r.PathValue("id"))
	p, err := h.meta.GetEscalationPolicy(r.Context(), orgID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	members, channels, err := h.fetchOrgContext(r.Context(), orgID)
	if err != nil {
		http.Error(w, "fetch org context: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rotations := h.fetchRotationOptions(r.Context(), orgID)

	pol := buildPolicyVM(*p)
	h.render(w, r, "policy_edit", map[string]any{
		"User":                 uid,
		"UserEmail":            email,
		"OrgID":                orgID,
		"Policy":               pol,
		"Members":              members,
		"Channels":             channels,
		"Rotations":            rotations,
		"IsNew":                false,
		"DisableDefaultToggle": p.IsDefault,
		"Error":                "",
	})
}

// Save handles POST /policies/{id}.
func (h *PoliciesHandler) Save(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	policyID := domain.EscalationPolicyID(r.PathValue("id"))
	rawAction := r.FormValue("action")

	// action is either a bare verb ("add_stage", "save") or "verb:index"
	// for per-stage operations (move_up, move_down, remove_stage). Composite
	// keeps everything inside one <form>, avoiding nested-form / JS issues.
	action := rawAction
	stageIdx := -1
	if i := strings.Index(rawAction, ":"); i >= 0 {
		action = rawAction[:i]
		if n, err := strconv.Atoi(rawAction[i+1:]); err == nil {
			stageIdx = n
		}
	}

	// Load members and channels for re-rendering.
	members, channels, err := h.fetchOrgContext(r.Context(), orgID)
	if err != nil {
		http.Error(w, "fetch org context: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rotations := h.fetchRotationOptions(r.Context(), orgID)

	// Parse the form state.
	name := strings.TrimSpace(r.FormValue("name"))
	isDefault := r.FormValue("is_default") == "1"
	stages := parseStagesFromForm(r)

	// Check if this is a known/existing policy (to preserve is_default if needed).
	existingPolicy, _ := h.meta.GetEscalationPolicy(r.Context(), orgID, policyID)
	isNew := existingPolicy == nil

	// If editing an existing default, force is_default=true regardless of checkbox.
	if !isNew && existingPolicy.IsDefault {
		isDefault = true
	}

	// Helper to re-render the editor with an error.
	renderErr := func(errMsg string) {
		pol := policyVM{
			ID:        policyID,
			Name:      name,
			IsDefault: isDefault,
			Stages:    stages,
		}
		h.render(w, r, "policy_edit", map[string]any{
			"User":                 uid,
			"UserEmail":            email,
			"OrgID":                orgID,
			"Policy":               pol,
			"Members":              members,
			"Channels":             channels,
			"Rotations":            rotations,
			"IsNew":                isNew,
			"DisableDefaultToggle": !isNew && existingPolicy != nil && existingPolicy.IsDefault,
			"Error":                errMsg,
		})
	}

	// Stage reorder/add/remove operations — no persistence.
	switch action {
	case "add_stage":
		lastDelay := 0
		if len(stages) > 0 {
			lastDelay = stages[len(stages)-1].DelayMinutes + 5
		}
		stages = append(stages, stageVM{
			DelayMinutes: lastDelay,
			UserIDSet:    map[domain.UserID]bool{},
			ChannelIDSet: map[domain.NotificationChannelID]bool{},
			MinSeverity:  domain.SeverityWarning,
		})
		pol := policyVM{ID: policyID, Name: name, IsDefault: isDefault, Stages: stages}
		h.render(w, r, "policy_edit", map[string]any{
			"User":                 uid,
			"UserEmail":            email,
			"OrgID":                orgID,
			"Policy":               pol,
			"Members":              members,
			"Channels":             channels,
			"Rotations":            rotations,
			"IsNew":                isNew,
			"DisableDefaultToggle": !isNew && existingPolicy != nil && existingPolicy.IsDefault,
			"Error":                "",
		})
		return

	case "remove_stage":
		idx := stageIdx
		if idx < 0 || idx >= len(stages) {
			renderErr("invalid stage index")
			return
		}
		stages = append(stages[:idx], stages[idx+1:]...)
		pol := policyVM{ID: policyID, Name: name, IsDefault: isDefault, Stages: stages}
		h.render(w, r, "policy_edit", map[string]any{
			"User":                 uid,
			"UserEmail":            email,
			"OrgID":                orgID,
			"Policy":               pol,
			"Members":              members,
			"Channels":             channels,
			"Rotations":            rotations,
			"IsNew":                isNew,
			"DisableDefaultToggle": !isNew && existingPolicy != nil && existingPolicy.IsDefault,
			"Error":                "",
		})
		return

	case "move_up":
		idx := stageIdx
		if idx <= 0 || idx >= len(stages) {
			renderErr("invalid stage index for move_up")
			return
		}
		stages[idx-1], stages[idx] = stages[idx], stages[idx-1]
		pol := policyVM{ID: policyID, Name: name, IsDefault: isDefault, Stages: stages}
		h.render(w, r, "policy_edit", map[string]any{
			"User":                 uid,
			"UserEmail":            email,
			"OrgID":                orgID,
			"Policy":               pol,
			"Members":              members,
			"Channels":             channels,
			"Rotations":            rotations,
			"IsNew":                isNew,
			"DisableDefaultToggle": !isNew && existingPolicy != nil && existingPolicy.IsDefault,
			"Error":                "",
		})
		return

	case "move_down":
		idx := stageIdx
		if idx < 0 || idx >= len(stages)-1 {
			renderErr("invalid stage index for move_down")
			return
		}
		stages[idx], stages[idx+1] = stages[idx+1], stages[idx]
		pol := policyVM{ID: policyID, Name: name, IsDefault: isDefault, Stages: stages}
		h.render(w, r, "policy_edit", map[string]any{
			"User":                 uid,
			"UserEmail":            email,
			"OrgID":                orgID,
			"Policy":               pol,
			"Members":              members,
			"Channels":             channels,
			"Rotations":            rotations,
			"IsNew":                isNew,
			"DisableDefaultToggle": !isNew && existingPolicy != nil && existingPolicy.IsDefault,
			"Error":                "",
		})
		return

	case "save":
		domainStages := stagesToDomain(stages)
		if err := validatePolicy(name, domainStages); err != nil {
			renderErr(policySaveErrorMessage(err))
			return
		}

		createdAt := time.Now().UTC()
		if existingPolicy != nil {
			createdAt = existingPolicy.CreatedAt
		}
		p := &domain.EscalationPolicy{
			ID:        policyID,
			OrgID:     orgID,
			Name:      name,
			IsDefault: isDefault,
			Stages:    domainStages,
			CreatedAt: createdAt,
		}
		if err := h.meta.UpsertEscalationPolicy(r.Context(), p); err != nil {
			renderErr("Failed to save policy: " + err.Error())
			return
		}
		http.Redirect(w, r, "/policies", http.StatusSeeOther)

	default:
		http.Error(w, "unknown action: "+action, http.StatusBadRequest)
	}
}

// Delete handles POST /policies/{id}/delete.
func (h *PoliciesHandler) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}

	id := domain.EscalationPolicyID(r.PathValue("id"))

	// Tenant check + default guard.
	p, err := h.meta.GetEscalationPolicy(r.Context(), orgID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if p.IsDefault {
		http.Error(w, "cannot delete the default escalation policy", http.StatusBadRequest)
		return
	}

	if err := h.meta.DeleteEscalationPolicy(r.Context(), orgID, id); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "delete policy: "+err.Error(), http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/policies", http.StatusSeeOther)
}

func (h *PoliciesHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	tmpl, ok := h.tmpl[page]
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
