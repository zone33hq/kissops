// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// HealthFunc evaluates the support rules against the live instance. Injected
// because building the input needs the storage handle, which handlers must
// not import (same reason as BundleBuilder).
type HealthFunc func(ctx context.Context) (support.Report, error)

// BuildInfo is the provenance triple, passed in rather than imported: handlers
// do not depend on internal/app.
type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

// InstanceEventsFunc reads the instance error log (I5); level is "" or an
// exact level ("ERROR", "WARN").
type InstanceEventsFunc func(ctx context.Context, level string) ([]domain.InstanceEvent, error)

// InstanceSeenCookie remembers when this browser last opened the Instance
// page, for the nav badge (I15). Unix seconds.
const InstanceSeenCookie = "kops_inst_seen"

// InstanceHandler renders the owner-only Instance page: which build this is,
// whether it is healthy, and the support bundle.
type InstanceHandler struct {
	build BuildInfo
	tmpl  map[string]*template.Template
	// supportSendEnabled gates the Instance page's Send-to-support button.
	// False by default: there is no public intake in this repository, and a
	// button that cannot work is the false-signal failure this feature has
	// already shipped twice. Set
	// with WithSupportSend once KISSOPS_SUPPORT_URL is configured.
	supportSendEnabled bool
	// health runs the Health panel's diagnosis on each page load. Nil hides
	// the panel (handler tests that only care about the build triple).
	health HealthFunc
	// events reads the instance error log for the Recent errors section. Nil
	// hides the section.
	events InstanceEventsFunc
	// dropped reports selflog.Dropped(): events the writer could not persist
	// (queue full or store unavailable), shown as a banner above the list.
	dropped func() int64
	// selfReport reports the self-report forwarder's lifetime sent/dropped
	// counts. Nil hides the stats line (no KISSOPS_SELF_DSN configured).
	selfReport func() (sent, dropped int64)
	profile    func(ctx context.Context) (*domain.StorageProfile, error)
	beats      func() []selfstat.BeatRecord
}

func NewInstanceHandler(build BuildInfo, tmpl map[string]*template.Template) *InstanceHandler {
	return &InstanceHandler{build: build, tmpl: tmpl}
}

// WithSupportSend enables the Instance page's Send-to-support button. Callers
// pass whether an intake is actually configured (KISSOPS_SUPPORT_URL != "")
// — see internal/app/server.go — so the button only ever appears next to a
// route that can act on it.
func (h *InstanceHandler) WithSupportSend(enabled bool) *InstanceHandler {
	h.supportSendEnabled = enabled
	return h
}

// WithHealth enables the Health panel.
func (h *InstanceHandler) WithHealth(f HealthFunc) *InstanceHandler {
	h.health = f
	return h
}

// WithEvents enables the Recent errors section.
func (h *InstanceHandler) WithEvents(f InstanceEventsFunc, dropped func() int64) *InstanceHandler {
	h.events, h.dropped = f, dropped
	return h
}

// WithDatabase enables the Database panel: the latest storage measurement and
// when the maintenance jobs last finished. On SaaS this is the only place the
// instance-wide numbers show (/usage withholds them from tenants), and the
// page is already gated to instance operators.
func (h *InstanceHandler) WithDatabase(profile func(ctx context.Context) (*domain.StorageProfile, error), beats func() []selfstat.BeatRecord) *InstanceHandler {
	h.profile, h.beats = profile, beats
	return h
}

// WithSelfReport shows how many of this server's own errors have been
// forwarded to KISSOPS_SELF_DSN. nil (the zero value) means off.
func (h *InstanceHandler) WithSelfReport(stats func() (sent, dropped int64)) *InstanceHandler {
	h.selfReport = stats
	return h
}

func (h *InstanceHandler) Show(w http.ResponseWriter, r *http.Request) {
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	orgID, _ := auth.ActiveOrgFromContext(r.Context())

	data := map[string]any{
		"User":               uid,
		"UserEmail":          email,
		"OrgID":              orgID,
		"Build":              h.build,
		"SupportSendEnabled": h.supportSendEnabled,
	}

	if h.health != nil {
		data["HealthEnabled"] = true
		rep, err := h.health(r.Context())
		switch {
		case err == nil:
			data["Health"] = rep.Findings
		case errors.Is(err, context.DeadlineExceeded):
			slog.Error("instance: health diagnosis timed out")
			data["HealthError"] = "Diagnosis timed out. The same checks are in the support bundle below."
		default:
			// Logged, not shown: a collector error can name a database path.
			slog.Error("instance: health diagnosis failed", "err", err)
			data["HealthError"] = "Diagnosis unavailable right now. The same checks are in the support bundle below."
		}
	}

	if h.events != nil {
		level := ""
		if r.URL.Query().Get("level") == "error" {
			level = "ERROR"
		}
		evs, err := h.events(r.Context(), level)
		if err != nil {
			// Ruling (Task 4): failures go through slog with a constant
			// message, never log.Printf.
			slog.Warn("instance: recent errors unavailable", "err", err)
		}
		data["EventsEnabled"] = true
		data["Events"] = evs
		data["EventsLevel"] = strings.ToLower(level)
		data["EventsDropped"] = h.dropped()
		if h.selfReport != nil {
			sent, dropped := h.selfReport()
			data["SelfReportOn"] = true
			data["SelfReportSent"] = sent
			data["SelfReportDropped"] = dropped
		}
		http.SetCookie(w, &http.Cookie{
			Name: InstanceSeenCookie, Value: strconv.FormatInt(time.Now().Unix(), 10),
			Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600,
		})
	}

	if h.profile != nil {
		data["DatabaseEnabled"] = true
		prof, err := h.profile(r.Context())
		if err != nil {
			slog.Warn("instance: storage profile unavailable", "err", err)
		}
		if prof != nil {
			data["DB"] = prof
			top := prof.Tables
			if len(top) > 10 {
				top = top[:10]
			}
			data["DBTop"] = top
			if prof.TotalBytes > 0 {
				data["DBReclaimPct"] = int(prof.ReclaimableBytes * 100 / prof.TotalBytes)
			}
		}
		var last []map[string]any
		for _, b := range h.beats() {
			if label, ok := maintenanceLabels[b.Name]; ok {
				last = append(last, map[string]any{"Label": label, "At": b.At, "Failed": b.ErrType != ""})
			}
		}
		data["DBLastRuns"] = last
	}

	h.render(w, r, data)
}

// maintenanceLabels names the heartbeats the Database panel lists.
var maintenanceLabels = map[string]string{
	"backup":     "Backup",
	"partitions": "Partition upkeep",
	"pruner":     "Retention and compaction",
}

func (h *InstanceHandler) render(w http.ResponseWriter, r *http.Request, data map[string]any) {
	tmpl, ok := h.tmpl["instance"]
	if !ok {
		http.Error(w, "template not found: instance", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", MergeChrome(r.Context(), data)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
