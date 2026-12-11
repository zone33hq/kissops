// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"time"
)

// BackupReport is one timestamped, hash-chained record of a backup job's
// outcome (text or JSON). Append-only; never updated after insert.
type BackupReport struct {
	ID        int64
	OrgID     OrgID
	ProjectID ProjectID
	Source    string
	Format    string // "text" | "json"
	Body      string
	SizeBytes int64 // 0 = unknown
	Timestamp time.Time
	PrevHash  string
	RowHash   string
}

// BackupInventoryItem is one row in a per-source backup file/object inventory.
type BackupInventoryItem struct {
	Name       string
	SizeBytes  int64
	ModifiedAt time.Time
}

// BackupInventorySnapshot replaces inventory for one (org, project, source).
type BackupInventorySnapshot struct {
	OrgID     OrgID
	ProjectID ProjectID
	Source    string
	Items     []BackupInventoryItem
}

// BackupSchedule declares the expected cadence for one source. The watcher
// fires an alert if no report arrives within expected_every + grace.
type BackupSchedule struct {
	OrgID         OrgID
	ProjectID     ProjectID
	Source        string
	ExpectedEvery time.Duration
	GraceWindow   time.Duration
}

// BackupSourceSummary aggregates state per source for the Backups page.
type BackupSourceSummary struct {
	Source          string
	LastReportAt    *time.Time
	LastSizeBytes   int64
	ReportCount     int
	Schedule        *BackupSchedule
	IsLate          bool
	InventoryCount  int
	InventoryBytes  int64
	OldestInventory *time.Time
	NewestInventory *time.Time
}

// LateBackup is a snapshot of a (project, source) that has not received a
// report in expected_every + grace_window. Used by the alert evaluator.
type LateBackup struct {
	OrgID         OrgID
	ProjectID     ProjectID
	Source        string
	LastReportAt  *time.Time
	ExpectedEvery time.Duration
	GraceWindow   time.Duration
}

// BackupStore persists backup reports, inventory and schedules.
type BackupStore interface {
	// IngestReport appends a new row, computing prev_hash + row_hash from the
	// last existing row for (org, project, source). Returns the inserted row.
	IngestReport(ctx context.Context, r *BackupReport) (*BackupReport, error)
	ListReports(ctx context.Context, orgID OrgID, projectID ProjectID, since, until time.Time, limit int) ([]BackupReport, error)
	ListReportsForSource(ctx context.Context, orgID OrgID, projectID ProjectID, source string, since, until time.Time) ([]BackupReport, error)

	ReplaceInventory(ctx context.Context, snap *BackupInventorySnapshot, at time.Time) error
	ListInventory(ctx context.Context, orgID OrgID, projectID ProjectID, source string) ([]BackupInventoryItem, error)

	UpsertSchedule(ctx context.Context, s *BackupSchedule) error
	DeleteSchedule(ctx context.Context, orgID OrgID, projectID ProjectID, source string) error
	ListSchedules(ctx context.Context, orgID OrgID, projectID ProjectID) ([]BackupSchedule, error)

	// SummariseSources composes the per-source view for the Backups page.
	SummariseSources(ctx context.Context, orgID OrgID, projectID ProjectID, now time.Time) ([]BackupSourceSummary, error)

	// ListLateBackups returns one org's schedules whose last report ts is older
	// than now - (expected_every + grace_window), or which have no reports at
	// all. Scoped in SQL: it used to return every schedule on the instance and
	// leave BackupLate to filter by org in Go, once per org per tick.
	ListLateBackups(ctx context.Context, orgID OrgID, now time.Time) ([]LateBackup, error)

	// ListShrunkBackups returns one org's sources whose newest sized report is
	// dramatically smaller than its recent norm — the backup failure that
	// actually costs people their data, because the job still runs on time.
	ListShrunkBackups(ctx context.Context, orgID OrgID) ([]ShrunkBackup, error)
}

// ShrunkBackup is a source whose newest report is dramatically smaller than its
// recent norm.
//
// This is the backup failure that actually costs people their data. A dump that
// stops running fires BackupLate and someone notices. A dump that keeps running
// on an empty database, a rotated-away credential or a mistyped table list
// keeps reporting on time, at 2 MB instead of 145 MB, and looks perfectly
// healthy until the day it is restored.
type ShrunkBackup struct {
	OrgID       OrgID
	ProjectID   ProjectID
	Source      string
	LatestBytes int64
	// MedianBytes is the median of the preceding reports, which is what makes
	// this robust: one anomalous run cannot move the baseline the way a mean
	// would.
	MedianBytes int64
	At          time.Time
}
