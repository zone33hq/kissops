// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// ChainAudit is the per-source verification result for a compliance report.
type ChainAudit struct {
	Source       string
	RowsVerified int
	Status       string // "VALID" | "BROKEN"
	BrokenAtID   int64  // first row id where the chain broke (0 if valid)
	FirstHash    string
	LastHash     string
}

// SourcePeriodStats is per-source aggregation across the report period.
type SourcePeriodStats struct {
	Source         string
	Schedule       *domain.BackupSchedule
	ReportCount    int
	OnTimeCount    int
	OnTimePct      float64
	LongestGap     time.Duration
	InventoryCount int
	InventoryBytes int64
	Oldest         *time.Time
	Newest         *time.Time
}

// LateIncident is one historical late-backup alert in the reporting period.
type LateIncident struct {
	OpenedAt time.Time
	Source   string
	Summary  string
	Status   string
}

// BackupReportHandler renders the printable HTML compliance report.
type BackupReportHandler struct {
	meta    BackupsMetaStore
	backups domain.BackupStore
	alerts  AlertsLister
	tmpl    map[string]*template.Template
}

// AlertsLister is the narrow ListAlerts-for-project slice used by the report.
type AlertsLister interface {
	ListAlertsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, statusFilter string, sinceDays, limit int) ([]domain.Alert, error)
}

func NewBackupReportHandler(meta BackupsMetaStore, backups domain.BackupStore, alerts AlertsLister, tmpl map[string]*template.Template) *BackupReportHandler {
	return &BackupReportHandler{meta: meta, backups: backups, alerts: alerts, tmpl: tmpl}
}

func (h *BackupReportHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	pid := CurrentProjectIDFromContext(r.Context())
	if pid == "" {
		pid = domain.ProjectID(r.URL.Query().Get("project"))
	}
	if pid == "" {
		http.Error(w, "project required", http.StatusBadRequest)
		return
	}
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "quarter"
	}
	now := time.Now().UTC()
	since, until, periodLabel := periodRange(period, now)

	project, _ := h.meta.GetProject(r.Context(), orgID, pid)

	// Pull all reports in the window in one query, group by source for
	// per-source chain verification + stats.
	reports, _ := h.backups.ListReports(r.Context(), orgID, pid, since, until, 5000)
	bySource := map[string][]domain.BackupReport{}
	for _, rep := range reports {
		bySource[rep.Source] = append(bySource[rep.Source], rep)
	}
	scheds, _ := h.backups.ListSchedules(r.Context(), orgID, pid)
	schedBySource := map[string]*domain.BackupSchedule{}
	for i := range scheds {
		schedBySource[scheds[i].Source] = &scheds[i]
	}

	sources := make([]string, 0, len(bySource))
	for s := range bySource {
		sources = append(sources, s)
	}
	for s := range schedBySource {
		if _, ok := bySource[s]; !ok {
			sources = append(sources, s)
		}
	}
	sort.Strings(sources)

	var audits []ChainAudit
	var stats []SourcePeriodStats
	for _, src := range sources {
		// Chain verification — walk in ASC id order (ListReports returns DESC,
		// fetch a per-source ASC list).
		chain, _ := h.backups.ListReportsForSource(r.Context(), orgID, pid, src, since, until)
		audit := verifyChain(src, chain)
		audits = append(audits, audit)

		// Period stats.
		s := SourcePeriodStats{Source: src, Schedule: schedBySource[src]}
		s.ReportCount = len(chain)
		if s.Schedule != nil && len(chain) > 0 {
			threshold := s.Schedule.ExpectedEvery + s.Schedule.GraceWindow
			for i, rep := range chain {
				if i == 0 {
					if rep.Timestamp.Sub(since) <= threshold {
						s.OnTimeCount++
					}
				} else {
					gap := rep.Timestamp.Sub(chain[i-1].Timestamp)
					if gap <= threshold {
						s.OnTimeCount++
					}
					if gap > s.LongestGap {
						s.LongestGap = gap
					}
				}
			}
			if len(chain) > 0 {
				s.OnTimePct = float64(s.OnTimeCount) / float64(len(chain)) * 100
			}
		}
		inv, _ := h.backups.ListInventory(r.Context(), orgID, pid, src)
		s.InventoryCount = len(inv)
		for _, it := range inv {
			s.InventoryBytes += it.SizeBytes
			t := it.ModifiedAt
			if s.Oldest == nil || t.Before(*s.Oldest) {
				s.Oldest = &t
			}
			if s.Newest == nil || t.After(*s.Newest) {
				s.Newest = &t
			}
		}
		stats = append(stats, s)
	}

	// Late incidents: alerts with trigger_kind=backup_late opened in window.
	var incidents []LateIncident
	if h.alerts != nil {
		alerts, _ := h.alerts.ListAlertsForProject(r.Context(), orgID, pid, "any", 0, 500)
		for _, a := range alerts {
			if a.TriggerKind != "backup_late" {
				continue
			}
			if a.OpenedAt.Before(since) || !a.OpenedAt.Before(until) {
				continue
			}
			incidents = append(incidents, LateIncident{
				OpenedAt: a.OpenedAt,
				Source:   sourceFromDedup(a.DedupKey),
				Summary:  a.Summary,
				Status:   string(a.Status),
			})
		}
	}

	data := map[string]any{
		"Project":     project,
		"PeriodLabel": periodLabel,
		"PeriodSince": since,
		"PeriodUntil": until,
		"GeneratedAt": now,
		"Stats":       stats,
		"Audits":      audits,
		"Incidents":   incidents,
	}
	tmpl, ok := h.tmpl["backup_report"]
	if !ok {
		http.Error(w, "template not found: backup_report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// verifyChain recomputes row_hash for every row, requiring prev_hash to match
// the previous row's row_hash. Stops at the first break and reports it.
func verifyChain(src string, rows []domain.BackupReport) ChainAudit {
	a := ChainAudit{Source: src, Status: "VALID"}
	if len(rows) == 0 {
		return a
	}
	a.FirstHash = rows[0].RowHash
	a.LastHash = rows[len(rows)-1].RowHash
	var prev string
	for _, r := range rows {
		if r.PrevHash != prev {
			a.Status = "BROKEN"
			a.BrokenAtID = r.ID
			return a
		}
		recompute := computeRowHash(prev, r.Timestamp, r.SizeBytes, r.Body)
		if recompute != r.RowHash {
			a.Status = "BROKEN"
			a.BrokenAtID = r.ID
			return a
		}
		prev = r.RowHash
		a.RowsVerified++
	}
	return a
}

// computeRowHash MUST mirror sqlite.hashBackupRow byte-for-byte. Any drift
// makes every audited chain report BROKEN. Specifically: the timestamp
// format is time.RFC3339Nano (the same constant the storage layer uses for
// the `ts` column — `meta.go: const timeFmt = time.RFC3339Nano`), not the
// stale "2006-01-02 15:04:05.000" the migration's docstring suggests.
// Round-tripping through parseTime → RFC3339Nano is stable: trailing-zero
// nanoseconds are normalised on the way in, so re-formatting is idempotent.
func computeRowHash(prev string, ts time.Time, size int64, body string) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte(":"))
	h.Write([]byte(ts.UTC().Format(time.RFC3339Nano)))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(size, 10)))
	h.Write([]byte(":"))
	h.Write([]byte(body))
	return hex.EncodeToString(h.Sum(nil))
}

// sourceFromDedup pulls the trailing source name out of "backup-late:<proj>:<source>".
func sourceFromDedup(key string) string {
	last := 0
	for i := 0; i < len(key); i++ {
		if key[i] == ':' {
			last = i + 1
		}
	}
	if last >= len(key) {
		return ""
	}
	return key[last:]
}

// periodRange resolves a period string ("quarter", "year", "2026Q1", "2026")
// into a [since, until) window relative to now.
func periodRange(period string, now time.Time) (time.Time, time.Time, string) {
	switch period {
	case "year":
		y := now.Year()
		s := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
		u := time.Date(y+1, 1, 1, 0, 0, 0, 0, time.UTC)
		return s, u, strconv.Itoa(y)
	case "quarter", "":
		y := now.Year()
		q := (int(now.Month())-1)/3 + 1
		s := time.Date(y, time.Month((q-1)*3+1), 1, 0, 0, 0, 0, time.UTC)
		u := s.AddDate(0, 3, 0)
		return s, u, strconv.Itoa(y) + "Q" + strconv.Itoa(q)
	}
	// Try explicit "YYYYQn" or "YYYY".
	if len(period) == 6 && period[4] == 'Q' {
		y, _ := strconv.Atoi(period[:4])
		q, _ := strconv.Atoi(period[5:])
		if y > 0 && q >= 1 && q <= 4 {
			s := time.Date(y, time.Month((q-1)*3+1), 1, 0, 0, 0, 0, time.UTC)
			return s, s.AddDate(0, 3, 0), period
		}
	}
	if y, err := strconv.Atoi(period); err == nil && y > 0 {
		s := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
		return s, s.AddDate(1, 0, 0), period
	}
	// Fallback: current quarter.
	return periodRange("quarter", now)
}
