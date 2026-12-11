// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"crypto/rand"
	"encoding/hex"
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

type RotationsHandler struct {
	meta domain.MetaStore
	tmpl map[string]*template.Template
}

func NewRotationsHandler(meta domain.MetaStore, tmpl map[string]*template.Template) *RotationsHandler {
	return &RotationsHandler{meta: meta, tmpl: tmpl}
}

// rotationRow is the per-rotation view-model used by the rotations list
// page and the rotation detail's "current on call" header. Carries the
// resolved current-on-call email + override status, with timestamps pre-
// formatted in the rotation's local timezone so the template renders ONE
// consistent clock (no UTC/CEST mix).
type rotationRow struct {
	Rotation          domain.Rotation
	PrimaryEmail      string
	PrimaryUserID     domain.UserID
	HasOverride       bool   // true → there's an active non-cancelled override
	OverrideEndsLocal string // pre-formatted in rotation's tz, e.g. "Mon May 18, 11:00 CEST"
	OverrideID        domain.RotationOverrideID
}

// orgMemberOption mirrors assigneeOption from the alerts feature; we keep
// it local to this file rather than importing across handlers.
type orgMemberOption struct {
	UserID domain.UserID
	Email  string
}

// --- List + Create ---

func (h *RotationsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	rotations, err := h.meta.ListRotations(r.Context(), orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	rows := make([]rotationRow, 0, len(rotations))
	for _, rot := range rotations {
		rows = append(rows, h.buildRotationRow(r, orgID, rot, now))
	}

	members, _ := h.orgMembers(r, orgID)

	data := map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Rotations": rows,
		"Members":   members,
		"Now":       now,
	}
	h.render(w, r, "rotations_list", data)
}

// Create handles POST /rotations. The form supplies only metadata
// (name, cadence, handoff, timezone) — the roster is auto-seeded with
// the caller's UserID so the rotation always passes the non-empty-roster
// invariant. All roster work happens on the detail page via the verb
// editor; the create form's job is just to spin up the shell.
func (h *RotationsHandler) Create(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Seed user_ids with the caller so rotationFromForm's roster check
	// passes (allowEmptyRoster=false). The auth middleware already
	// guarantees uid is in orgID, so the downstream membership check
	// inside CreateRotation succeeds.
	r.Form["user_ids"] = []string{string(uid)}
	rot, err := h.rotationFromForm(orgID, r, "", false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rot.ID = newRotationID()
	rot.CreatedAt = time.Now().UTC()
	if err := h.meta.CreateRotation(r.Context(), rot); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/rotations/"+string(rot.ID), http.StatusSeeOther)
}

// --- Detail + Update + Delete ---

func (h *RotationsHandler) Detail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	id := domain.RotationID(r.PathValue("id"))
	rot, err := h.meta.GetRotation(r.Context(), orgID, id)
	if err != nil {
		http.Error(w, "rotation not found", http.StatusNotFound)
		return
	}
	h.renderDetail(w, r, orgID, rot, false)
}

// renderDetail builds the detail-page view-model and renders the template.
// Shared by GET /rotations/{id} (Detail) and the verb-action branches of
// POST /rotations/{id} (Update). `pending` is true when the rotation
// passed in carries in-flight, unsaved edits — the template uses it to
// show an "unsaved changes" banner.
func (h *RotationsHandler) renderDetail(w http.ResponseWriter, r *http.Request, orgID domain.OrgID, rot *domain.Rotation, pending bool) {
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	now := time.Now().UTC()
	row := h.buildRotationRow(r, orgID, *rot, now)

	members, _ := h.orgMembers(r, orgID)
	emails := make(map[domain.UserID]string, len(members))
	memberByID := make(map[domain.UserID]orgMemberOption, len(members))
	for _, m := range members {
		emails[m.UserID] = m.Email
		memberByID[m.UserID] = m
	}

	// Roster + Available split. Roster preserves the in-memory playlist
	// order; Available is org members not yet in the playlist (sorted by
	// email — orgMembers already returns them sorted).
	type rosterEntry struct {
		UserID  domain.UserID
		Email   string
		IsFirst bool
		IsLast  bool
	}
	rosterSet := map[domain.UserID]struct{}{}
	for _, u := range rot.UserIDs {
		rosterSet[u] = struct{}{}
	}
	roster := make([]rosterEntry, 0, len(rot.UserIDs))
	for i, u := range rot.UserIDs {
		em := emails[u]
		if em == "" {
			em = string(u) // fallback if a member was removed but the verb hasn't been re-applied
		}
		roster = append(roster, rosterEntry{
			UserID:  u,
			Email:   em,
			IsFirst: i == 0,
			IsLast:  i == len(rot.UserIDs)-1,
		})
	}
	available := make([]orgMemberOption, 0)
	for _, m := range members {
		if _, in := rosterSet[m.UserID]; !in {
			available = append(available, m)
		}
	}

	// Next 8 shift changes (handoff events). One row per handoff, formatted
	// in the rotation's local timezone so "Mondays at 09:00 Europe/Paris"
	// reads correctly in the table.
	type shiftRow struct {
		Local string // formatted in rotation's tz, e.g. "Mon May 26, 09:00 CEST"
		Email string
	}
	loc, locErr := time.LoadLocation(rot.Timezone)
	if locErr != nil {
		loc = time.UTC
	}
	changes := domain.NextShiftChanges(rot, now, 8)
	upcoming := make([]shiftRow, 0, len(changes))
	for _, c := range changes {
		email := emails[c.UserID]
		if email == "" {
			email = string(c.UserID)
		}
		upcoming = append(upcoming, shiftRow{
			Local: c.At.In(loc).Format("Mon Jan 2, 15:04 MST"),
			Email: email,
		})
	}

	nextHandoffLocal := domain.NextHandoffAfter(rot, now).In(loc).Format("Mon Jan 2, 15:04 MST")

	data := map[string]any{
		"User":             uid,
		"UserEmail":        email,
		"OrgID":            orgID,
		"Rotation":         rot,
		"Row":              row,
		"Roster":           roster,
		"Available":        available,
		"Members":          members,
		"Upcoming":         upcoming,
		"NextHandoffLocal": nextHandoffLocal,
		"Now":              now,
		"Timezones":        commonTimezones,
		"WeekdayNames":     weekdayNames,
		"Pending":          pending,
	}
	h.render(w, r, "rotation_detail", data)
}

// Update is the unified POST handler for /rotations/{id}. It dispatches
// on `action`:
//   - "save" (or empty/default) → validate + persist + redirect
//   - "add_member:<userID>"     → append to roster (skip duplicates), re-render
//   - "remove_member:<idx>"     → drop roster[idx], re-render
//   - "move_up:<idx>"           → swap roster[idx-1], roster[idx], re-render
//   - "move_down:<idx>"         → swap roster[idx], roster[idx+1], re-render
//
// The verb branches re-render the detail template with the IN-MEMORY
// mutated rotation; no DB write happens until the user clicks Save.
func (h *RotationsHandler) Update(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := domain.RotationID(r.PathValue("id"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	existing, err := h.meta.GetRotation(r.Context(), orgID, id)
	if err != nil {
		http.Error(w, "rotation not found", http.StatusNotFound)
		return
	}

	rawAction := r.FormValue("action")
	action := rawAction
	idx := -1
	var arg string
	if i := strings.Index(rawAction, ":"); i >= 0 {
		action = rawAction[:i]
		arg = rawAction[i+1:]
		if n, err := strconv.Atoi(arg); err == nil {
			idx = n
		}
	}

	// Verb branches: rebuild the rotation from the form (allowing transient
	// empty roster), apply the mutation, re-render.
	if action != "" && action != "save" {
		updated, ferr := h.rotationFromForm(orgID, r, id, true /* allowEmptyRoster */)
		if ferr != nil {
			http.Error(w, ferr.Error(), http.StatusBadRequest)
			return
		}
		updated.ID = id
		updated.CreatedAt = existing.CreatedAt

		switch action {
		case "add_member":
			addID := domain.UserID(strings.TrimSpace(arg))
			if addID != "" {
				dup := false
				for _, u := range updated.UserIDs {
					if u == addID {
						dup = true
						break
					}
				}
				if !dup {
					updated.UserIDs = append(updated.UserIDs, addID)
				}
			}
		case "remove_member":
			if idx >= 0 && idx < len(updated.UserIDs) {
				updated.UserIDs = append(updated.UserIDs[:idx], updated.UserIDs[idx+1:]...)
			}
		case "move_up":
			if idx > 0 && idx < len(updated.UserIDs) {
				updated.UserIDs[idx-1], updated.UserIDs[idx] = updated.UserIDs[idx], updated.UserIDs[idx-1]
			}
		case "move_down":
			if idx >= 0 && idx < len(updated.UserIDs)-1 {
				updated.UserIDs[idx], updated.UserIDs[idx+1] = updated.UserIDs[idx+1], updated.UserIDs[idx]
			}
		default:
			http.Error(w, "unknown action "+action, http.StatusBadRequest)
			return
		}

		h.renderDetail(w, r, orgID, updated, true /* pending */)
		return
	}

	// Save branch: full validation + persist.
	updated, err := h.rotationFromForm(orgID, r, id, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated.ID = id
	updated.CreatedAt = existing.CreatedAt
	if err := h.meta.UpdateRotation(r.Context(), updated); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/rotations/"+string(id), http.StatusSeeOther)
}

func (h *RotationsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := domain.RotationID(r.PathValue("id"))
	if err := h.meta.DeleteRotation(r.Context(), orgID, id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/rotations", http.StatusSeeOther)
}

// --- Take the Pager / Cancel override ---

func (h *RotationsHandler) TakePager(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	uid, _ := auth.UserFromContext(r.Context())
	id := domain.RotationID(r.PathValue("id"))

	rot, err := h.meta.GetRotation(r.Context(), orgID, id)
	if err != nil {
		http.Error(w, "rotation not found", http.StatusNotFound)
		return
	}

	now := time.Now().UTC()
	kind := r.FormValue("duration_kind")
	var endsAt time.Time
	switch kind {
	case "", "until_handoff":
		endsAt = domain.NextHandoffAfter(rot, now)
		if endsAt.IsZero() || !endsAt.After(now) {
			endsAt = now.Add(4 * time.Hour) // sane fallback
		}
	case "4h":
		endsAt = now.Add(4 * time.Hour)
	case "24h":
		endsAt = now.Add(24 * time.Hour)
	case "custom":
		raw := r.FormValue("ends_at")
		// HTML datetime-local sends "2026-05-17T14:30" (no tz). Interpret in
		// the rotation's timezone so the user sees what they meant.
		loc, lerr := time.LoadLocation(rot.Timezone)
		if lerr != nil {
			loc = time.UTC
		}
		t, perr := time.ParseInLocation("2006-01-02T15:04", raw, loc)
		if perr != nil {
			http.Error(w, "invalid ends_at", http.StatusBadRequest)
			return
		}
		endsAt = t.UTC()
	default:
		http.Error(w, "invalid duration_kind", http.StatusBadRequest)
		return
	}
	if !endsAt.After(now) {
		http.Error(w, "ends_at must be in the future", http.StatusBadRequest)
		return
	}
	if endsAt.After(now.Add(30 * 24 * time.Hour)) {
		http.Error(w, "ends_at cannot be more than 30 days out", http.StatusBadRequest)
		return
	}

	// The caller is the user taking the pager (subject to org-membership
	// check inside CreateRotationOverride).
	ov := &domain.RotationOverride{
		ID:         newOverrideID(),
		RotationID: id,
		OrgID:      orgID,
		UserID:     uid,
		StartsAt:   now,
		EndsAt:     endsAt,
		CreatedBy:  uid,
		CreatedAt:  now,
	}
	if err := h.meta.CreateRotationOverride(r.Context(), ov); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Redirect: if the form came from the War Room (referer set), bounce
	// back there; otherwise to the rotation detail page.
	if ref := r.Header.Get("Referer"); strings.Contains(ref, "/warroom") {
		http.Redirect(w, r, ref, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/rotations/"+string(id), http.StatusSeeOther)
}

func (h *RotationsHandler) CancelOverride(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	rotID := domain.RotationID(r.PathValue("id"))
	ovID := domain.RotationOverrideID(r.PathValue("ovid"))
	now := time.Now().UTC()
	if err := h.meta.CancelRotationOverride(r.Context(), orgID, ovID, now); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if ref := r.Header.Get("Referer"); strings.Contains(ref, "/warroom") {
		http.Redirect(w, r, ref, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/rotations/"+string(rotID), http.StatusSeeOther)
}

// --- Helpers ---

// buildRotationRow resolves the current on-call user (honouring overrides)
// and packages the rotation for list/widget rendering. All timestamps are
// pre-formatted in the rotation's local timezone — never UTC.
func (h *RotationsHandler) buildRotationRow(r *http.Request, orgID domain.OrgID, rot domain.Rotation, now time.Time) rotationRow {
	row := rotationRow{Rotation: rot}
	uid, err := h.meta.ResolveOnCall(r.Context(), orgID, rot.ID, 0, now)
	if err == nil && uid != nil {
		row.PrimaryUserID = *uid
		if u, err := h.meta.GetUserByID(r.Context(), *uid); err == nil && u != nil {
			row.PrimaryEmail = u.Email
		}
	}
	// Surface the active override (if any) so the widget can show "until …"
	// and offer a one-click cancel.
	overrides, _ := h.meta.ListActiveOverrides(r.Context(), orgID, rot.ID, now)
	if len(overrides) > 0 {
		ov := overrides[0] // most-recent CreatedAt first (ORDER BY)
		loc, lerr := time.LoadLocation(rot.Timezone)
		if lerr != nil {
			loc = time.UTC
		}
		row.HasOverride = true
		row.OverrideEndsLocal = ov.EndsAt.In(loc).Format("Mon Jan 2, 15:04 MST")
		row.OverrideID = ov.ID
	}
	return row
}

// rotationFromForm constructs a Rotation (sans ID + CreatedAt) from POSTed
// form fields. Validates and computes anchor_at.
//
// allowEmptyRoster lets the verb-render path accept transiently empty
// rosters (after the user removes the last member). The save path
// passes false; CreateRotation/UpdateRotation will reject empty rosters
// downstream regardless.
func (h *RotationsHandler) rotationFromForm(orgID domain.OrgID, r *http.Request, _ domain.RotationID, allowEmptyRoster bool) (*domain.Rotation, error) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		return nil, errors.New("name is required")
	}
	cadence := r.FormValue("cadence")
	switch cadence {
	case domain.RotationCadenceWeekly, domain.RotationCadenceDaily:
	default:
		return nil, fmt.Errorf("invalid cadence %q", cadence)
	}
	tz := r.FormValue("timezone")
	if tz == "" {
		tz = "UTC"
	}
	handoffTime := r.FormValue("handoff_time")
	if handoffTime == "" {
		handoffTime = "09:00"
	}
	handoffDay := ""
	if cadence == domain.RotationCadenceWeekly {
		handoffDay = strings.ToLower(r.FormValue("handoff_day"))
		if _, ok := weekdayMap[handoffDay]; !ok {
			return nil, fmt.Errorf("invalid handoff_day %q", handoffDay)
		}
	}
	roster := r.Form["user_ids"]
	if len(roster) == 0 && !allowEmptyRoster {
		return nil, errors.New("roster cannot be empty")
	}
	userIDs := make([]domain.UserID, 0, len(roster))
	seen := map[domain.UserID]struct{}{}
	for _, u := range roster {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		uid := domain.UserID(u)
		if _, dup := seen[uid]; dup {
			continue // verb re-render path may produce a transient duplicate; drop it
		}
		seen[uid] = struct{}{}
		userIDs = append(userIDs, uid)
	}
	anchor, err := computeAnchor(cadence, handoffDay, handoffTime, tz, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("compute anchor: %w", err)
	}
	return &domain.Rotation{
		OrgID:       orgID,
		Name:        name,
		Cadence:     cadence,
		HandoffDay:  handoffDay,
		HandoffTime: handoffTime,
		Timezone:    tz,
		AnchorAt:    anchor,
		UserIDs:     userIDs,
	}, nil
}

// orgMembers returns active members sorted by email — the assignee picker
// data set, reused for the rotation roster picker.
func (h *RotationsHandler) orgMembers(r *http.Request, orgID domain.OrgID) ([]orgMemberOption, error) {
	memberships, err := h.meta.ListMembershipsForOrg(r.Context(), orgID)
	if err != nil {
		return nil, err
	}
	out := make([]orgMemberOption, 0, len(memberships))
	for _, m := range memberships {
		u, err := h.meta.GetUserByID(r.Context(), m.UserID)
		if err != nil || u == nil {
			continue
		}
		out = append(out, orgMemberOption{UserID: m.UserID, Email: u.Email})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, nil
}

func (h *RotationsHandler) render(w http.ResponseWriter, r *http.Request, tmplName string, data map[string]any) {
	tmpl, ok := h.tmpl[tmplName]
	if !ok {
		http.Error(w, "template not found: "+tmplName, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// --- Anchor math ---

// computeAnchor turns (cadence, handoff_day, handoff_time, tz) into the UTC
// instant at which shift 1 began. We pick the most recent past occurrence
// of the handoff so the current shift index is 0 right after creation.
func computeAnchor(cadence, handoffDay, handoffTime, tzName string, now time.Time) (time.Time, error) {
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return time.Time{}, fmt.Errorf("load tz %q: %w", tzName, err)
	}
	var hh, mm int
	if _, err := fmt.Sscanf(handoffTime, "%d:%d", &hh, &mm); err != nil {
		return time.Time{}, fmt.Errorf("parse handoff_time %q: %w", handoffTime, err)
	}
	if hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return time.Time{}, fmt.Errorf("invalid handoff_time %q", handoffTime)
	}
	nowLocal := now.In(loc)
	if cadence == domain.RotationCadenceDaily {
		anchor := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), hh, mm, 0, 0, loc)
		if anchor.After(nowLocal) {
			anchor = anchor.AddDate(0, 0, -1)
		}
		return anchor.UTC(), nil
	}
	// weekly
	target, ok := weekdayMap[handoffDay]
	if !ok {
		return time.Time{}, fmt.Errorf("invalid handoff_day %q", handoffDay)
	}
	diff := int(nowLocal.Weekday()) - int(target)
	if diff < 0 {
		diff += 7
	}
	anchorDay := nowLocal.AddDate(0, 0, -diff)
	anchor := time.Date(anchorDay.Year(), anchorDay.Month(), anchorDay.Day(), hh, mm, 0, 0, loc)
	if anchor.After(nowLocal) {
		anchor = anchor.AddDate(0, 0, -7)
	}
	return anchor.UTC(), nil
}

var weekdayMap = map[string]time.Weekday{
	"sunday":    time.Sunday,
	"monday":    time.Monday,
	"tuesday":   time.Tuesday,
	"wednesday": time.Wednesday,
	"thursday":  time.Thursday,
	"friday":    time.Friday,
	"saturday":  time.Saturday,
}

var weekdayNames = []string{"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"}

// commonTimezones is a short curated picker for the rotation form. Users
// can extend by typing a custom value — the server will accept any IANA
// name that time.LoadLocation knows about.
var commonTimezones = []string{
	"UTC",
	"Europe/Paris",
	"Europe/London",
	"Europe/Berlin",
	"America/New_York",
	"America/Los_Angeles",
	"America/Sao_Paulo",
	"Asia/Tokyo",
	"Asia/Singapore",
	"Australia/Sydney",
}

func newRotationID() domain.RotationID {
	return domain.RotationID("rot_" + randHex(12))
}
func newOverrideID() domain.RotationOverrideID {
	return domain.RotationOverrideID("ovr_" + randHex(12))
}
func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// numericPathValue extracts a positive int path value (used by an inline
// roster reorder endpoint — not wired in V1; placeholder to avoid an
// unused-import build break when we revisit). Kept here so the next pass
// has a known location to extend.
var _ = strconv.Atoi
