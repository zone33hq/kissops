// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

// ArchiveDest is one resolved destination: where one (org, project) archives
// to. ProjectID "" is the org default. Source says which layer it came from
// and is never persisted.
type ArchiveDest struct {
	OrgID     OrgID
	ProjectID ProjectID
	Provider  string // scaleway | aws | minio | other
	Endpoint  string // https://s3.fr-par.scw.cloud
	Region    string
	Bucket    string
	Prefix    string
	// Categories lists the optional categories (access, app). Audit is
	// implicit on every enabled destination; see ArchivesCategory.
	Categories []string
	AccessKey  string
	// SecretKey is plaintext, present only in memory after unsealing or when
	// read from the environment. SecretKeyEnc is what the row stores.
	SecretKey    string
	SecretKeyEnc []byte
	PathStyle    bool
	SSE          string // "" | AES256
	Enabled      bool

	LastTestAt          *time.Time
	LastTestError       string
	LastVerifyAt        *time.Time
	VerifyJSON          string
	LastSuccessAt       *time.Time
	LastError           string
	ConsecutiveFailures int
	CreatedAt           time.Time
	UpdatedAt           time.Time

	Source string // env | org | project
}

// ArchivesCategory reports whether cat is archived by this destination.
// Audit is always on for an enabled destination; that is the immutability
// claim made true by construction.
func (d *ArchiveDest) ArchivesCategory(cat string) bool {
	if d == nil || !d.Enabled {
		return false
	}
	if cat == "audit" {
		return true
	}
	for _, c := range d.Categories {
		if c == cat {
			return true
		}
	}
	return false
}

// HourPartition identifies one archive object: one hour of one category of
// one project. Day is UTC midnight.
type HourPartition struct {
	OrgID     OrgID
	ProjectID ProjectID
	Category  string
	Day       time.Time
	Hour      int
}

func (p HourPartition) Start() time.Time  { return p.Day.UTC().Add(time.Duration(p.Hour) * time.Hour) }
func (p HourPartition) End() time.Time    { return p.Start().Add(time.Hour) }
func (p HourPartition) DayString() string { return p.Day.UTC().Format("2006-01-02") }

// ObjectKey is the Hive-style key under prefix. Slashes around the prefix are
// trimmed so "acme/" and "/acme" produce the same key.
func (p HourPartition) ObjectKey(prefix string) string {
	key := fmt.Sprintf("org_id=%s/project_id=%s/category=%s/dt=%s/hh=%02d/logs.jsonl.gz",
		p.OrgID, p.ProjectID, p.Category, p.DayString(), p.Hour)
	return joinPrefix(prefix, key)
}

// ManifestKey is the per-org, per-day manifest object under prefix.
func ManifestKey(prefix string, orgID OrgID, day time.Time) string {
	return joinPrefix(prefix, fmt.Sprintf("org_id=%s/_manifest/%s.jsonl", orgID, day.UTC().Format("2006-01-02")))
}

func joinPrefix(prefix, key string) string {
	if prefix = strings.Trim(prefix, "/"); prefix != "" {
		return prefix + "/" + key
	}
	return key
}

// ArchiveObject is one manifest row: an uploaded object and its place in the
// hash chain for its (org, project, category).
type ArchiveObject struct {
	HourPartition
	Bucket     string
	ObjectKey  string
	Format     string // jsonl.gz
	RowCount   int64
	SizeBytes  int64
	SHA256     string
	PrevSHA256 string
	MinTS      time.Time
	MaxTS      time.Time
	WrittenAt  time.Time
}

// ArchiveQuery selects manifest rows for cold search: objects of one
// (org, project) whose hour overlaps [Since, Until). Category "" means any
// archived category.
type ArchiveQuery struct {
	OrgID     OrgID
	ProjectID ProjectID
	Category  string
	Since     time.Time
	Until     time.Time
	Limit     int
}

// RowFilter is applied to every decoded line during a cold scan.
type RowFilter struct {
	Level  string
	Search string
	Since  time.Time
	Until  time.Time
}

// Match reports whether e passes the filter. Search is a substring test on
// the raw text, case-sensitive like the hot LIKE is on SQLite.
func (f RowFilter) Match(e LogEvent) bool {
	if f.Level != "" && !strings.EqualFold(e.Level, f.Level) {
		return false
	}
	if !f.Since.IsZero() && e.Timestamp.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && !e.Timestamp.Before(f.Until) {
		return false
	}
	if f.Search != "" && !bytes.Contains(e.Raw, []byte(f.Search)) {
		return false
	}
	return true
}

// ScanStats is what a cold search reports next to its rows. Truncated is
// always surfaced; a capped scan must never read as a complete one.
type ScanStats struct {
	ObjectsScanned int
	ObjectsMissing int
	// ObjectsFailed counts objects that exist but could not be read or
	// decoded during this scan; FailedKeys names them. Their rows are absent
	// from the result and the caller must say so.
	ObjectsFailed   int
	FailedKeys      []string
	BytesRead       int64
	Matches         int
	Truncated       bool
	TruncatedReason string
	// CoveredFrom is the start of the oldest hour fully scanned; when
	// Truncated, results cover [CoveredFrom, Until) only.
	CoveredFrom time.Time
	Elapsed     time.Duration
}

// ArchiveFloor is the oldest sealed hour of one (project, category) that has
// rows in the hot store and no manifest row. Prune must not delete rows at or
// after Start until the grace period passes.
type ArchiveFloor struct {
	ProjectID ProjectID
	Category  string
	Start     time.Time
	Hours     int // unarchived sealed hours behind this floor, for the gauge
}

// ArchiveProjectStats is one row of the settings page's archived-data table.
type ArchiveProjectStats struct {
	ProjectID  ProjectID
	Objects    int64
	SizeBytes  int64
	OldestHour time.Time
	NewestHour time.Time
}

// ArchiveDestStore persists destinations. Get is exact on (org, project);
// resolution across project -> org -> env lives in internal/archive.
type ArchiveDestStore interface {
	GetArchiveDest(ctx context.Context, orgID OrgID, projectID ProjectID) (*ArchiveDest, error)
	// ListArchiveDests returns every enabled row on the instance. System scope,
	// for an operator-level view; the tiering worker resolves destinations per
	// (org, project) instead and does not call this.
	ListArchiveDests(ctx context.Context) ([]ArchiveDest, error)
	UpsertArchiveDest(ctx context.Context, d *ArchiveDest) error
	RecordArchiveTest(ctx context.Context, orgID OrgID, projectID ProjectID, at time.Time, cause error) error
	RecordArchiveVerify(ctx context.Context, orgID OrgID, projectID ProjectID, at time.Time, resultJSON string) error
	// RecordArchiveHealth bumps last_success_at and resets failures on nil,
	// or records last_error and increments failures.
	RecordArchiveHealth(ctx context.Context, orgID OrgID, projectID ProjectID, at time.Time, cause error) error
}

// ArchiveManifest persists the chain.
type ArchiveManifest interface {
	RecordArchiveObject(ctx context.Context, o *ArchiveObject) error
	// ListArchiveObjects returns objects overlapping the query window, newest
	// hour first, at most q.Limit (0 = no limit).
	ListArchiveObjects(ctx context.Context, q ArchiveQuery) ([]ArchiveObject, error)
	// LastArchiveObject is the chain tail for (org, project, category), or nil.
	LastArchiveObject(ctx context.Context, orgID OrgID, projectID ProjectID, category string) (*ArchiveObject, error)
	ArchiveStats(ctx context.Context, orgID OrgID) ([]ArchiveProjectStats, error)
	CountArchiveObjects(ctx context.Context, orgID OrgID) (int64, error)
}

// LogArchiveSource reads the hot store for the worker.
type LogArchiveSource interface {
	// StreamLogsForHour yields every row of the hour in ts order through fn.
	// One query; the cursor is closed when fn returns an error or the rows end.
	StreamLogsForHour(ctx context.Context, p HourPartition, fn func(LogEvent) error) error
	// NextLogAt returns the timestamp of the first row of (org, project,
	// category) at or after at. ok is false when there is none. One index
	// seek on idx_logs_recent: its cost does not depend on how many rows the
	// hot store holds, which is what lets the archive cursor scale.
	NextLogAt(ctx context.Context, orgID OrgID, projectID ProjectID, category string, at time.Time) (ts time.Time, ok bool, err error)
}

// ArchiveLease serialises the tiering worker across SaaS instances.
type ArchiveLease interface {
	// AcquireLease returns true when holder now owns name until now+ttl,
	// either because it was free, expired, or already held by holder.
	AcquireLease(ctx context.Context, name, holder string, ttl time.Duration, now time.Time) (bool, error)
}

// ObjectStore is the bucket. There is no Delete: the credentials KissOPS
// holds must not be able to delete, and the code must not be able to either.
type ObjectStore interface {
	Put(ctx context.Context, key string, body io.ReadSeeker, size int64, sha256Hex, contentType string) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
	List(ctx context.Context, prefix string) ([]string, error)
}

// ArchiveHealth is the per-destination state the status strip, the banner
// and the stalled-archive trigger read. Env destinations have no row, so
// their health lives in the worker's memory and resets on restart, which is
// acceptable: a restart is followed by a tick within 20 minutes.
type ArchiveHealth struct {
	OrgID               OrgID
	ProjectID           ProjectID // "" for the org default or env
	Source              string    // env | org | project
	LastSuccessAt       *time.Time
	LastError           string
	ConsecutiveFailures int
	LostHours           int

	// BehindSince is the start of the oldest sealed hour not archived yet,
	// across the org's streams; nil when everything sealed is archived.
	BehindSince *time.Time
}

// Archive stall thresholds, shared by the trigger, the /logs banner and the
// settings strip so the three can never disagree. Normal lag peaks around
// 2h15 (the hour itself, one hour of seal lag, a 15-minute tick).
const (
	ArchiveStalledFailures = 3
	ArchiveStalledAge      = 6 * time.Hour
	ArchiveCatchingUpAge   = 3 * time.Hour
)

// Behind is how far the oldest unarchived sealed hour trails now; 0 when up
// to date.
func (h ArchiveHealth) Behind(now time.Time) time.Duration {
	if h.BehindSince == nil {
		return 0
	}
	return now.Sub(*h.BehindSince)
}

// Stalled is true when uploads keep failing with no success for
// ArchiveStalledAge, or — whatever the error counters say — when the oldest
// unarchived hour is ArchiveStalledAge old. The second rule catches every
// cause the counters cannot see: a dead worker, a stuck lease, a bug.
func (h ArchiveHealth) Stalled(now time.Time) bool {
	failing := h.ConsecutiveFailures >= ArchiveStalledFailures &&
		(h.LastSuccessAt == nil || now.Sub(*h.LastSuccessAt) >= ArchiveStalledAge)
	return failing || h.Behind(now) >= ArchiveStalledAge
}

// StallCause is what a stalled banner or alert names as the reason.
func (h ArchiveHealth) StallCause() string {
	if h.LastError != "" {
		return h.LastError
	}
	return "no upload error recorded; check that the archive worker is running"
}

// ArchiveHealthSource lists health for one org.
//
// Partial-result contract: rows may be returned non-nil alongside a non-nil
// error. That means the destination rows themselves were read fine but the
// BehindSince gauge could not be computed for one or more of them (left nil
// on the affected rows); callers must show both the rows and the error
// rather than treating a non-nil error as "nothing to show".
type ArchiveHealthSource interface {
	ListArchiveHealth(ctx context.Context, orgID OrgID) ([]ArchiveHealth, error)
}
