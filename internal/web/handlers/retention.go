// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// RetentionMetaStore is the narrow subset the retention settings page needs.
type RetentionMetaStore interface {
	ChromeMetaStore
	GetRetentionPolicy(ctx context.Context, orgID domain.OrgID) (*domain.RetentionPolicy, error)
	UpsertRetentionPolicy(ctx context.Context, p *domain.RetentionPolicy) error
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
}

// RetentionHandler renders and saves the org's data-retention policy.
//
// The policy has existed since the first migration and the pruner has always
// enforced it — but only as a bootstrap default, reachable through no screen at
// all. "Vous gardez mes logs combien de temps ?" is the first question an
// agency's own client asks, and until now the honest answer was "open a Go
// file". This is the screen that answers it.
type RetentionHandler struct {
	meta RetentionMetaStore
	tmpl map[string]*template.Template
}

func NewRetentionHandler(meta RetentionMetaStore, tmpl map[string]*template.Template) *RetentionHandler {
	return &RetentionHandler{meta: meta, tmpl: tmpl}
}

// retentionField is one editable knob. Keeping the list in one slice means the
// form, the parser and the page copy cannot drift apart.
type retentionField struct {
	Name  string // form field name
	Label string
	Help  string
	Days  int
	Get   func(*domain.RetentionPolicy) int  `json:"-"`
	Set   func(*domain.RetentionPolicy, int) `json:"-"`
}

// retentionFields is deliberately shorter than RetentionPolicy.
//
// Not exposed, and each for a reason rather than an oversight:
//   - HotLogDays is vestigial for logs; prune uses the per-category fields
//     below, and surfacing two competing log-retention knobs would be worse
//     than one.
//   - ColdLogDays is reserved for the Parquet cold tier and nothing may wire it
//     up without a new decision.
//   - TransactionsRawDays / TransactionsRollupDays are internal performance
//     aggregates with a 2-day raw default, not customer data anyone asks about.
func retentionFields(p *domain.RetentionPolicy) []retentionField {
	return []retentionField{
		{
			Name: "errors_days", Label: "Errors", Days: p.ErrorsDays,
			Help: "Stack traces and error events. Groups and their counts survive; the individual events are deleted.",
			Get:  func(p *domain.RetentionPolicy) int { return p.ErrorsDays },
			Set:  func(p *domain.RetentionPolicy, v int) { p.ErrorsDays = v },
		},
		{
			Name: "app_log_days", Label: "Application logs", Days: p.AppLogDays,
			Help: "Your app's own log lines.",
			Get:  func(p *domain.RetentionPolicy) int { return p.AppLogDays },
			Set:  func(p *domain.RetentionPolicy, v int) { p.AppLogDays = v },
		},
		{
			Name: "access_log_days", Label: "Access logs", Days: p.AccessLogDays,
			Help: "HTTP access lines. The highest-volume category, and the one most likely to carry IP addresses.",
			Get:  func(p *domain.RetentionPolicy) int { return p.AccessLogDays },
			Set:  func(p *domain.RetentionPolicy, v int) { p.AccessLogDays = v },
		},
		{
			Name: "audit_log_days", Label: "Audit logs", Days: p.AuditLogDays,
			Help: "Who did what. Usually the category you keep longest.",
			Get:  func(p *domain.RetentionPolicy) int { return p.AuditLogDays },
			Set:  func(p *domain.RetentionPolicy, v int) { p.AuditLogDays = v },
		},
		{
			Name: "metrics_days", Label: "Host metrics", Days: p.MetricsDays,
			Help: "CPU, memory, disk and container samples from the agent.",
			Get:  func(p *domain.RetentionPolicy) int { return p.MetricsDays },
			Set:  func(p *domain.RetentionPolicy, v int) { p.MetricsDays = v },
		},
		{
			Name: "pings_days", Label: "Uptime & cron pings", Days: p.PingsDays,
			Help: "Individual probe results, used for the latency sparkline and current status. The 90-day uptime history is kept separately, much longer, so lowering this does not lose it.",
			Get:  func(p *domain.RetentionPolicy) int { return p.PingsDays },
			Set:  func(p *domain.RetentionPolicy, v int) { p.PingsDays = v },
		},
	}
}

// retentionMinDays / retentionMaxDays bound what the form accepts. The floor is
// 1, not 0: zero means "never prune" to the pruner (cut() returns a zero time
// and the job is skipped), and offering an unbounded-growth setting behind a
// number input is how someone fills a disk by typing a zero.
const (
	retentionMinDays = 1
	retentionMaxDays = 3650
)

func (h *RetentionHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	policy := h.policyOrDefault(r.Context(), orgID)
	h.render(w, r, map[string]any{
		"User":           uid,
		"UserEmail":      email,
		"OrgID":          orgID,
		"Fields":         retentionFields(policy),
		"MinDays":        retentionMinDays,
		"MaxDays":        retentionMaxDays,
		"Saved":          r.URL.Query().Get("saved") != "",
		"AgentAuditDays": policy.AgentAuditRetentionDays(),
	})
}

func (h *RetentionHandler) Save(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	policy := h.policyOrDefault(r.Context(), orgID)
	for _, f := range retentionFields(policy) {
		raw := r.FormValue(f.Name)
		if raw == "" {
			continue // field absent from the form: leave it as it was
		}
		v, err := strconv.Atoi(raw)
		if err != nil || v < retentionMinDays || v > retentionMaxDays {
			http.Error(w, f.Label+": enter a whole number of days between "+
				strconv.Itoa(retentionMinDays)+" and "+strconv.Itoa(retentionMaxDays),
				http.StatusBadRequest)
			return
		}
		f.Set(policy, v)
	}
	// Not in retentionFields: D11 allows exactly 15 or 30 days, not a range.
	if raw := r.FormValue("agent_audit_days"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || (v != 15 && v != 30) {
			http.Error(w, "Agent audit log: choose 15 or 30 days", http.StatusBadRequest)
			return
		}
		policy.AgentAuditDays = v
	}
	policy.OrgID = orgID
	policy.UpdatedAt = time.Now().UTC()
	if err := h.meta.UpsertRetentionPolicy(r.Context(), policy); err != nil {
		http.Error(w, "save: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings/retention?saved=1", http.StatusSeeOther)
}

// policyOrDefault returns the org's stored policy, or the self-hosted defaults
// when none has been written yet — which is the state of every install that has
// never opened this page.
func (h *RetentionHandler) policyOrDefault(ctx context.Context, orgID domain.OrgID) *domain.RetentionPolicy {
	if p, err := h.meta.GetRetentionPolicy(ctx, orgID); err == nil && p != nil {
		return p
	}
	def := domain.DefaultSelfHosted(orgID, time.Now().UTC())
	return &def
}

func (h *RetentionHandler) render(w http.ResponseWriter, r *http.Request, data map[string]any) {
	tmpl, ok := h.tmpl["retention"]
	if !ok {
		http.Error(w, "template not found: retention", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", MergeChrome(r.Context(), data)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
