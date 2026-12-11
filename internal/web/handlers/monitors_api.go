// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/probes"
)

// MonitorsAPIStore is the narrow MetaStore subset the monitors JSON API
// needs. domain.MetaStore satisfies it.
type MonitorsAPIStore interface {
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	ListPingMonitors(ctx context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error)
	GetPingMonitor(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID) (*domain.PingMonitor, error)
	UpsertPingMonitor(ctx context.Context, m *domain.PingMonitor) error
	DeletePingMonitor(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID) error
	UpdateMonitorTLSExpiry(ctx context.Context, orgID domain.OrgID, id domain.PingMonitorID, expiry *time.Time) error
}

type MonitorsAPI struct {
	meta  MonitorsAPIStore
	pings domain.PingStore // nil unless WithPings wired it; only SLA needs it
}

// maxSLADays bounds the window the SLA endpoint will compute. It matches the
// default PingRollupDays (400): past that the rollup has been pruned, and a
// percentage over days that were deleted is a fabrication.
const maxSLADays = 400

func NewMonitorsAPI(meta MonitorsAPIStore) *MonitorsAPI { return &MonitorsAPI{meta: meta} }

// monitorBody is the JSON request shape shared by Create and Update.
type monitorBody struct {
	ProjectID            string `json:"project_id"`
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	ExpectedEverySeconds int    `json:"expected_every_seconds"`
	GraceWindowSeconds   int    `json:"grace_window_seconds"`
	URL                  string `json:"url"`
	ExpectedStatus       int    `json:"expected_status"`
	TimeoutSeconds       int    `json:"timeout_seconds"`
	Method               string `json:"method"`
	BodyContains         string `json:"body_contains"`
	// SLOTarget is an optional availability target in percent (99.95). Absent
	// means no target: the measured figure is still reported, just without an
	// error budget beside it.
	SLOTarget *float64 `json:"slo_target"`
	// Config carries the field values for any kind besides the two that
	// predate the registry (cron, uptime) — a tcp monitor's "host", a dns
	// monitor's "record"/"type"/..., keyed exactly as that kind's Fields().
	Config map[string]string `json:"config"`
}

// knownMonitorKinds lists every kind name monitorBody.normalize accepts, for
// the "unknown monitor kind" error message: the two kinds that predate the
// registry (uptime, cron) first, then every registered kind besides uptime,
// sorted by name (probes.Kinds()'s order).
func knownMonitorKinds() []string {
	out := []string{"uptime", "cron"}
	for _, k := range probes.Kinds() {
		if k.Name() != "uptime" {
			out = append(out, k.Name())
		}
	}
	return out
}

// normalize applies the same defaults the HTML form handler has always used,
// and rejects the handful of shapes that make no sense: no name, an unknown
// kind, an uptime monitor with nothing to probe or a method the runner would
// refuse forever (httpKind.Validate — GET, HEAD or POST), a config field that
// is a literal ${NAME} reference (RejectLiteralVarRefs — that syntax belongs
// to kissops.yaml, resolved before kissops-cli apply ever calls this endpoint; a
// literal one here would page forever, since ValidateFields itself now
// accepts it), or a generic-kind monitor whose Config fails that kind's own
// Validate.
func (b *monitorBody) normalize() error {
	if b.Name == "" {
		return errors.New("name is required")
	}
	if b.Kind == "" {
		b.Kind = "cron"
	}
	var k probes.Kind
	if b.Kind != "cron" {
		var ok bool
		k, ok = probes.Lookup(b.Kind)
		if !ok {
			return fmt.Errorf("unknown monitor kind %s; known: %s", b.Kind, strings.Join(knownMonitorKinds(), ", "))
		}
	}
	if b.ExpectedEverySeconds <= 0 {
		b.ExpectedEverySeconds = 60
	}
	if b.GraceWindowSeconds <= 0 {
		b.GraceWindowSeconds = 30
	}
	if b.ExpectedStatus == 0 {
		b.ExpectedStatus = 200
	}
	if b.TimeoutSeconds <= 0 {
		b.TimeoutSeconds = 10
	}
	if b.TimeoutSeconds > 30 {
		b.TimeoutSeconds = 30
	}
	if b.Method == "" {
		b.Method = "GET"
	}
	b.Method = strings.ToUpper(b.Method)
	// Bounded because a wrong target is quietly misleading rather than loudly
	// broken: over 100 can never be met, and 0 is how the column already
	// spells "no target" — a caller who means that omits the field.
	if b.SLOTarget != nil && (*b.SLOTarget <= 0 || *b.SLOTarget > 100) {
		return errors.New("slo_target must be between 0 and 100")
	}

	switch {
	case b.Kind == "uptime":
		if b.URL == "" {
			return errors.New("url is required for uptime monitors")
		}
		cfg := probes.ConfigFor(b.uptimeMonitor())
		if err := probes.RejectLiteralVarRefs(k.Fields(), cfg); err != nil {
			return err
		}
		// Defaults above are applied first so a method the API left blank
		// (defaulted to GET) validates the same as one the caller spelled
		// out — the same cfg shape the runner builds and probes against
		// (probes.ConfigFor), so a row that passes here never sits skipped
		// by Tick's own Validate-before-queue check.
		if err := k.Validate(cfg); err != nil {
			return err
		}
	case b.Kind != "cron":
		if err := probes.RejectLiteralVarRefs(k.Fields(), b.Config); err != nil {
			return err
		}
		if err := k.Validate(b.Config); err != nil {
			return err
		}
	}
	return nil
}

// uptimeMonitor builds the narrow domain.PingMonitor probes.ConfigFor reads
// for kind "uptime": just the typed columns that back it, none of the
// identity fields (id, org, project, ...) normalize has no business filling
// in.
func (b *monitorBody) uptimeMonitor() domain.PingMonitor {
	return domain.PingMonitor{
		Kind: "uptime", URL: b.URL, Method: b.Method,
		ExpectedStatus: b.ExpectedStatus, TimeoutSeconds: b.TimeoutSeconds,
		BodyContains: b.BodyContains, SLOTarget: b.SLOTarget,
	}
}

func (a *MonitorsAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	mons, err := a.meta.ListPingMonitors(r.Context(), orgID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	mons = KeepAllowedProjects(r.Context(), mons, func(m domain.PingMonitor) domain.ProjectID { return m.ProjectID })
	if !canSeeSecrets(r) {
		for i := range mons {
			mons[i].Token = ""
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"monitors": mons})
}

// Create handles POST /api/v1/monitors.
func (a *MonitorsAPI) Create(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	var body monitorBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := body.normalize(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pid := domain.ProjectID(body.ProjectID)
	if _, err := a.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	if DenyHiddenProject(w, r.Context(), pid) {
		return
	}
	mon := &domain.PingMonitor{
		ID:             domain.PingMonitorID("mon_" + apiRandID(12)),
		OrgID:          orgID,
		ProjectID:      pid,
		Name:           body.Name,
		Kind:           body.Kind,
		Token:          apiRandID(24),
		ExpectedEvery:  time.Duration(body.ExpectedEverySeconds) * time.Second,
		GraceWindow:    time.Duration(body.GraceWindowSeconds) * time.Second,
		URL:            body.URL,
		ExpectedStatus: body.ExpectedStatus,
		TimeoutSeconds: body.TimeoutSeconds,
		Method:         body.Method,
		BodyContains:   body.BodyContains,
		SLOTarget:      body.SLOTarget,
		Config:         body.Config,
		CreatedAt:      time.Now().UTC(),
	}
	if err := a.meta.UpsertPingMonitor(r.Context(), mon); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitor": mon})
}

// Update handles PUT /api/v1/monitors/{id}. The monitor's identity — id, org,
// project, kind, token, creation time — cannot change through this endpoint;
// every other field is replaced wholesale from the body, with ONE exception:
// config. A body that omits config (the common case: renaming, retiming — an
// unregistered client wouldn't even know the shape of another kind's config)
// keeps the monitor's existing config instead of resetting to an empty map,
// because that reset would immediately fail a generic kind's own
// required-field Validate and brick the monitor on an otherwise-unrelated
// edit. A body that DOES send config replaces it wholesale, same as every
// other field: a key missing from the new config is gone, not merged with
// the old one. project_id in the body is ignored: a monitor cannot be moved
// between projects here.
func (a *MonitorsAPI) Update(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := domain.PingMonitorID(r.PathValue("id"))
	existing, err := a.meta.GetPingMonitor(r.Context(), orgID, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if DenyHiddenProject(w, r.Context(), existing.ProjectID) {
		return
	}
	var body monitorBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Kind == "" {
		body.Kind = existing.Kind
	} else if body.Kind != existing.Kind {
		writeJSONError(w, http.StatusBadRequest, "kind cannot change")
		return
	}
	// config is the one field this endpoint doesn't reset on omission — see
	// the doc comment above.
	if body.Config == nil {
		body.Config = existing.Config
	}
	if err := body.normalize(); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	urlChanged := body.URL != existing.URL
	updated := *existing
	updated.Name = body.Name
	updated.ExpectedEvery = time.Duration(body.ExpectedEverySeconds) * time.Second
	updated.GraceWindow = time.Duration(body.GraceWindowSeconds) * time.Second
	updated.URL = body.URL
	updated.ExpectedStatus = body.ExpectedStatus
	updated.TimeoutSeconds = body.TimeoutSeconds
	updated.Config = body.Config
	updated.Method = body.Method
	updated.BodyContains = body.BodyContains
	// PUT replaces the monitor, so an omitted slo_target clears the target —
	// the same semantics every other field here has.
	updated.SLOTarget = body.SLOTarget
	if err := a.meta.UpsertPingMonitor(r.Context(), &updated); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if urlChanged {
		if err := a.meta.UpdateMonitorTLSExpiry(r.Context(), orgID, id, nil); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		updated.TLSExpiresAt = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitor": &updated})
}

// Delete handles DELETE /api/v1/monitors/{id}.
func (a *MonitorsAPI) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := domain.PingMonitorID(r.PathValue("id"))
	existing, err := a.meta.GetPingMonitor(r.Context(), orgID, id)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if DenyHiddenProject(w, r.Context(), existing.ProjectID) {
		return
	}
	if err := a.meta.DeletePingMonitor(r.Context(), orgID, id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiRandID is an alias for the shared randID defined in monitors.go.
func apiRandID(n int) string { return randID(n) }

// WithPings wires the rollup reader the SLA endpoint needs. Optional so every
// existing MonitorsAPI construction (tests included) keeps working; SLA
// answers 503 without it rather than panicking.
func (a *MonitorsAPI) WithPings(p domain.PingStore) *MonitorsAPI {
	a.pings = p
	return a
}

// slaResponse is one monitor's measured availability over a window.
//
// Samples travels with the percentage on purpose: a figure computed from a
// handful of probes is weak evidence, and a consumer that only sees "100%"
// cannot tell that apart from a quarter of clean data.
type slaResponse struct {
	MonitorID string `json:"monitor_id"`
	Days      int    `json:"days"`
	Since     string `json:"since"`
	Samples   int64  `json:"samples"`
	OKs       int64  `json:"oks"`
	Fails     int64  `json:"fails"`
	// What the figure left out, so a consumer can audit it rather than trust
	// it: probes we could not take a verdict from, and probes inside a
	// declared maintenance window. Neither is in Samples.
	ExcludedUnmeasured  int64    `json:"excluded_unmeasured"`
	ExcludedMaintenance int64    `json:"excluded_maintenance"`
	UptimePct           float64  `json:"uptime_pct"`
	MeanMS              int64    `json:"mean_ms"`
	P50MS               int64    `json:"p50_ms"`
	P95MS               int64    `json:"p95_ms"`
	P99MS               int64    `json:"p99_ms"`
	SLOTarget           *float64 `json:"slo_target,omitempty"`
	// BudgetMinutesLeft is negative once the budget is blown — how far over is
	// what an operator needs. Absent when the monitor carries no target.
	BudgetMinutesLeft *float64 `json:"budget_minutes_left,omitempty"`
}

// SLA answers GET /api/v1/monitors/{id}/sla?days=90 from the daily rollup, so
// the CLI, the MCP tools and the status page all quote the same number.
//
// days is clamped to [1, maxSLADays]: asking for more days than the rollup is
// kept for would return a figure computed from a window the data does not
// cover, which is worse than being told the limit.
func (a *MonitorsAPI) SLA(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	if a.pings == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "uptime rollup unavailable")
		return
	}
	id := domain.PingMonitorID(r.PathValue("id"))
	mon, err := a.meta.GetPingMonitor(r.Context(), orgID, id)
	if err != nil || mon == nil {
		writeJSONError(w, http.StatusNotFound, "monitor not found")
		return
	}
	// A monitor id names its project. A member scoped to a subset of projects
	// must not read the availability of a monitor outside that subset, and
	// "not found" is the right answer: whether such a monitor exists is itself
	// that project's business.
	if len(KeepAllowedProjects(r.Context(), []domain.PingMonitor{*mon},
		func(m domain.PingMonitor) domain.ProjectID { return m.ProjectID })) == 0 {
		writeJSONError(w, http.StatusNotFound, "monitor not found")
		return
	}
	days := 90
	if v := strings.TrimSpace(r.URL.Query().Get("days")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSONError(w, http.StatusBadRequest, "days must be a positive integer")
			return
		}
		days = n
	}
	if days > maxSLADays {
		days = maxSLADays
	}

	now := time.Now().UTC()
	since := now.AddDate(0, 0, -days+1)
	windows, err := a.pings.UptimeWindowsForOrg(r.Context(), orgID, since, now)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "read uptime rollup")
		return
	}
	win := windows[id]
	out := slaResponse{
		MonitorID:           string(id),
		Days:                days,
		Since:               since.Format("2006-01-02"),
		Samples:             win.Samples(),
		OKs:                 win.OKs,
		Fails:               win.Fails,
		ExcludedUnmeasured:  win.Unmeasured,
		ExcludedMaintenance: win.Maintenance,
		UptimePct:           win.UptimePct(),
		MeanMS:              win.MeanMS(),
		P50MS:               win.Percentile(0.5),
		P95MS:               win.Percentile(0.95),
		P99MS:               win.Percentile(0.99),
		SLOTarget:           mon.SLOTarget,
	}
	if mon.SLOTarget != nil && win.HasData() {
		mins := win.BudgetLeft(*mon.SLOTarget, time.Minute).Minutes()
		out.BudgetMinutesLeft = &mins
	}
	writeJSON(w, http.StatusOK, out)
}
