// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// Scope decides which figures /usage may show. Global storage numbers describe
// every tenant's volume, so in SaaS they are operator-only (spec D12): the
// emails in KISSOPS_INSTANCE_ADMINS see them (WithOperators), customers never.
type Scope int

const (
	ScopeSelfHosted Scope = iota // single tenant: the global numbers are theirs
	ScopeSaaS                    // multi-tenant: global numbers are withheld
)

// usageStore is the narrow store surface this page needs.
type usageStore interface {
	ListRouteTimings(ctx context.Context, orgID domain.OrgID, since, until time.Time) ([]domain.RouteTimingRow, error)
	LatestStorageProfile(ctx context.Context) (*domain.StorageProfile, error)
	GetRetentionPolicy(ctx context.Context, orgID domain.OrgID) (*domain.RetentionPolicy, error)
}

// rescanner is the optional refresh hook. nil hides the Refresh button.
type rescanner interface {
	ScanIfDue(ctx context.Context) (bool, error)
	NextAllowed() time.Time
}

// dropCounter reports observations rejected by the RouteTimer cap. Surfaced so
// a silently-truncated measurement never reads as complete coverage.
type dropCounter interface {
	Dropped() int64
}

type UsageHandler struct {
	store   usageStore
	tmpl    map[string]*template.Template
	scope   Scope
	scanner rescanner
	drops   dropCounter
	// operators are the instance admins who see the global figures in SaaS
	// scope; self-hosted, the owner already is the operator.
	operators []string
}

func NewUsageHandler(store usageStore, tmpl map[string]*template.Template, scope Scope) *UsageHandler {
	return &UsageHandler{store: store, tmpl: tmpl, scope: scope}
}

// WithScanner enables the Refresh button.
func (h *UsageHandler) WithScanner(s rescanner) *UsageHandler {
	h.scanner = s
	return h
}

// WithOperators lets the instance admins (KISSOPS_INSTANCE_ADMINS) see the
// global storage figures in SaaS scope, the same page a self-hosted owner gets.
func (h *UsageHandler) WithOperators(emails []string) *UsageHandler {
	h.operators = emails
	return h
}

// WithDropCounter surfaces the RouteTimer's dropped-observation count.
func (h *UsageHandler) WithDropCounter(d dropCounter) *UsageHandler {
	h.drops = d
	return h
}

// SurfaceRow is one product area: its live bytes (self-hosted scope only —
// see buildSurfaceRows) and its route latency (always present, both scopes).
type SurfaceRow struct {
	Name        string
	Tables      []string
	RowCount    int64
	DataBytes   int64
	IndexBytes  int64
	TotalBytes  int64
	SampleCount int64
	P50MS       int64
	P95MS       int64
	MaxMS       int64
}

// Show renders the page for the caller's active org.
//
// Data is assembled into a map[string]any, not a typed struct, to match the
// rest of this package (see endpoints.go, channels.go): base.html
// unconditionally dereferences .User/.UserEmail/.OrgID/.Projects for the nav
// chrome, and html/template treats a missing *map key* as a harmless falsy
// zero value but a missing *struct field* as a hard execution error. Using a
// map here is what lets MergeChrome layer the shared nav data on top without
// every handler's view-model needing to embed it.
func (h *UsageHandler) Show(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, _ := auth.ActiveOrgFromContext(ctx)
	uid, _ := auth.UserFromContext(ctx)
	email, _ := auth.UserEmailFromContext(ctx)

	const windowHours = 24
	until := time.Now().UTC()
	since := until.Add(-windowHours * time.Hour)

	timings, err := h.store.ListRouteTimings(ctx, orgID, since, until)
	if err != nil {
		http.Error(w, "failed to load timings", http.StatusInternalServerError)
		return
	}
	profile, err := h.store.LatestStorageProfile(ctx)
	if err != nil {
		http.Error(w, "failed to load storage profile", http.StatusInternalServerError)
		return
	}

	showGlobal := h.scope == ScopeSelfHosted ||
		IsInstanceOperator(true, h.operators, email)

	// The retention section is static and per org, so it shows in both scopes.
	// A missing policy (an org created before policies existed) still lists
	// every table, with the days left blank.
	policy, err := h.store.GetRetentionPolicy(ctx, orgID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		http.Error(w, "failed to load retention policy", http.StatusInternalServerError)
		return
	}
	retentionGroups, configTables := buildRetentionGroups(policy)

	var dropped int64
	if h.drops != nil {
		dropped = h.drops.Dropped()
	}

	// surfacesTotal is the denominator for the share bars, and is deliberately
	// the sum across surfaces rather than the file's TotalBytes. On a database
	// carrying a lot of reclaimable dead space — 98% on the test instance —
	// every surface is a rounding error against the file total, so bars drawn
	// against it are all identical and say nothing. Against the surface sum
	// they answer the question the column actually asks: which product area
	// owns the data.
	var surfacesTotal int64
	surfaces := buildSurfaceRows(profile, timings, showGlobal)
	for _, s := range surfaces {
		surfacesTotal += s.TotalBytes
	}

	data := map[string]any{
		"User":          uid,
		"UserEmail":     email,
		"OrgID":         orgID,
		"WindowHours":   windowHours,
		"Surfaces":      surfaces,
		"SurfacesTotal": surfacesTotal,
		"ShowGlobal":    showGlobal,
		"ShowRefresh":   h.scanner != nil,
		"RefreshReady":  false,
		"NextScanAt":    time.Time{},
		"Dropped":       dropped,
		"HasSnapshot":   false,
		"Retention":     retentionGroups,
		"ConfigTables":  configTables,
	}
	if h.scanner != nil {
		nextAllowed := h.scanner.NextAllowed()
		data["NextScanAt"] = nextAllowed
		data["RefreshReady"] = nextAllowed.IsZero() || time.Now().After(nextAllowed)
	}
	if profile != nil {
		data["HasSnapshot"] = true
		data["Engine"] = profile.Engine
		data["CapturedAt"] = profile.CapturedAt
		if showGlobal {
			data["Tables"] = profile.Tables
			data["TotalBytes"] = profile.TotalBytes
			data["Reclaimable"] = profile.ReclaimableBytes
			if profile.TotalBytes > 0 {
				data["ReclaimPct"] = int(profile.ReclaimableBytes * 100 / profile.TotalBytes)
			} else {
				data["ReclaimPct"] = 0
			}
		}
	}

	tmpl, ok := h.tmpl["usage"]
	if !ok {
		http.Error(w, "template missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(ctx, data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "render failed", http.StatusInternalServerError)
	}
}

// Refresh triggers an out-of-band scan, subject to the shared throttle.
//
// The scan itself can take multiple minutes (a full dbstat pass), far longer
// than any browser or reverse proxy will hold a request open, and a client
// disconnect would otherwise cancel it mid-flight via r.Context(). So this
// starts the scan in the background against a context detached from the
// request's cancellation (but not its values) and redirects immediately; the
// scanner's own in-flight guard (ScanIfDue) already prevents a second
// concurrent scan, so firing this without waiting is safe. The user sees the
// result on their next visit to /usage, once CapturedAt moves forward.
func (h *UsageHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	if h.scanner == nil {
		http.Redirect(w, r, "/usage", http.StatusSeeOther)
		return
	}
	scanCtx := context.WithoutCancel(r.Context())
	go func() {
		if _, err := h.scanner.ScanIfDue(scanCtx); err != nil {
			slog.Error("usage: background refresh scan failed", "err", err)
		}
	}()
	http.Redirect(w, r, "/usage", http.StatusSeeOther)
}

// RetentionRow is one table in the "How long data is kept" section.
type RetentionRow struct {
	Table, Note, Kept string
}

// RetentionGroup is one class of RetentionRow, in display order.
type RetentionGroup struct {
	Title, Blurb string
	// Editable links the group to Settings → Retention.
	Editable bool
	Rows     []RetentionRow
}

var retentionGroupOrder = []struct {
	class        domain.RetentionClass
	title, blurb string
	editable     bool
}{
	{domain.RetentionRotated, "Deleted after your retention", "Rows older than this are deleted every day.", true},
	{domain.RetentionRolledUp, "Summaries", "Aggregates kept longer than the raw rows they sum.", false},
	{domain.RetentionSelfTrimming, "Removed when expired", "Gone once they expire or are replaced.", false},
	{domain.RetentionKeptForever, "Kept forever", "History, kept by design. Small rows; they only grow with activity.", false},
}

// buildRetentionGroups renders domain.RetentionCatalog for an org's policy.
// Configuration tables are only named, not listed: they hold what the org set
// up and are kept until it deletes them.
func buildRetentionGroups(policy *domain.RetentionPolicy) ([]RetentionGroup, []string) {
	var groups []RetentionGroup
	for _, g := range retentionGroupOrder {
		grp := RetentionGroup{Title: g.title, Blurb: g.blurb, Editable: g.editable}
		for _, r := range domain.RetentionCatalog {
			if r.Class != g.class {
				continue
			}
			row := RetentionRow{Table: r.Table, Note: r.Note}
			if r.Kept != nil && policy != nil {
				row.Kept = r.Kept(*policy)
			}
			grp.Rows = append(grp.Rows, row)
		}
		groups = append(groups, grp)
	}
	var config []string
	for _, r := range domain.RetentionCatalog {
		if r.Class == domain.RetentionConfig {
			config = append(config, r.Table)
		}
	}
	return groups, config
}

// buildSurfaceRows joins the storage profile to route timings per surface.
//
// showGlobal gates the byte/row-count columns at this data layer, not just in
// the template: profile.Tables is an instance-wide dbstat scan across every
// tenant sharing the engine, so in SaaS scope (showGlobal == false) this
// function never reads it at all — RowCount/DataBytes/IndexBytes/TotalBytes
// stay at their zero value on every returned row. There is no per-org
// apportionment here (e.g. "this org's rows ÷ total rows × table bytes")
// because dbstat has no per-row tenant attribution to apportion from, and a
// confident-looking estimate would be badly wrong for tables with uneven row
// sizes (error_events, dominated by a handful of fat stacktraces). Showing
// nothing beats showing a wrong number. Route timings carry a real org_id and
// are always exact, in both scopes.
func buildSurfaceRows(profile *domain.StorageProfile, timings []domain.RouteTimingRow, showGlobal bool) []SurfaceRow {
	byTable := map[string]domain.TableProfile{}
	if showGlobal && profile != nil {
		for _, t := range profile.Tables {
			byTable[t.Table] = t
		}
	}
	byRoute := map[string]domain.RouteTimingRow{}
	for _, t := range timings {
		agg := byRoute[t.Route]
		agg.Route = t.Route
		agg.SampleCount += t.SampleCount
		agg.SumMS += t.SumMS
		if t.MaxMS > agg.MaxMS {
			agg.MaxMS = t.MaxMS
		}
		for i := 0; i < domain.LatencyBucketCount; i++ {
			agg.Buckets[i] += t.Buckets[i]
		}
		byRoute[t.Route] = agg
	}

	out := make([]SurfaceRow, 0, len(domain.Surfaces))
	for _, s := range domain.Surfaces {
		row := SurfaceRow{Name: s.Name, Tables: s.Tables}
		if showGlobal {
			for _, tbl := range s.Tables {
				tp := byTable[tbl]
				row.RowCount += tp.RowCount
				row.DataBytes += tp.DataBytes
				row.IndexBytes += tp.IndexBytes
			}
			row.TotalBytes = row.DataBytes + row.IndexBytes
		}

		var merged domain.RouteTimingRow
		for _, rt := range s.Routes {
			t := byRoute[rt]
			merged.SampleCount += t.SampleCount
			merged.SumMS += t.SumMS
			if t.MaxMS > merged.MaxMS {
				merged.MaxMS = t.MaxMS
			}
			for i := 0; i < domain.LatencyBucketCount; i++ {
				merged.Buckets[i] += t.Buckets[i]
			}
		}
		row.SampleCount = merged.SampleCount
		row.P50MS = merged.Percentile(0.50)
		row.P95MS = merged.Percentile(0.95)
		row.MaxMS = merged.MaxMS
		out = append(out, row)
	}
	return out
}
