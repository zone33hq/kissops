// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// LostError is the message the prune guard records when unarchived hours
// are deleted; LostHoursFromError reads it back. One format, one parser.
func LostError(hours int, category string) error {
	return fmt.Errorf("pruned %d unarchived %s hours", hours, category)
}

// LostHoursFromError parses the LostError format back out of a row's
// last_error. Any other message (including "" or an unrelated failure)
// does not match the prefix and returns 0.
func LostHoursFromError(msg string) int {
	var n int
	_, _ = fmt.Sscanf(msg, "pruned %d unarchived", &n)
	return n
}

// EnvHealth is the in-memory health of the environment destination, per org,
// because that destination has no row to write to.
type EnvHealth struct {
	mu   sync.Mutex
	byOr map[domain.OrgID]*domain.ArchiveHealth
}

func NewEnvHealth() *EnvHealth { return &EnvHealth{byOr: map[domain.OrgID]*domain.ArchiveHealth{}} }

func (e *EnvHealth) get(orgID domain.OrgID) *domain.ArchiveHealth {
	h, ok := e.byOr[orgID]
	if !ok {
		h = &domain.ArchiveHealth{OrgID: orgID, Source: "env"}
		e.byOr[orgID] = h
	}
	return h
}

// Record mirrors ArchiveDestStore.RecordArchiveHealth for the env destination.
func (e *EnvHealth) Record(orgID domain.OrgID, at time.Time, cause error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.get(orgID)
	if cause == nil {
		t := at
		h.LastSuccessAt = &t
		h.LastError = ""
		h.ConsecutiveFailures = 0
		h.LostHours = 0
		return
	}
	h.LastError = cause.Error()
	h.ConsecutiveFailures++
}

// RecordLost adds hours pruned unarchived; the trigger reports and the next
// successful pass clears it via Get's consumer.
func (e *EnvHealth) RecordLost(orgID domain.OrgID, hours int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.get(orgID).LostHours += hours
}

func (e *EnvHealth) Get(orgID domain.OrgID) domain.ArchiveHealth {
	e.mu.Lock()
	defer e.mu.Unlock()
	return *e.get(orgID)
}

// healthTTL is how long one org's BehindSince — or the error computing it —
// is reused. The stalled trigger asks every 30 s per org and each stream costs
// a manifest read plus a seek (about 10 ms on Postgres, mostly planning over
// the day partitions). The gauge moves by the hour, so 5 minutes hides
// nothing. Failures are cached too: an uncached failure re-runs on every call.
const healthTTL = 5 * time.Minute

// behindEntry is one org's cached gauge. since is the last BehindSince this
// view will report; on a non-cancellation gauge error it is carried forward
// from the previous entry instead of reset to nil (cachedBehind), so an
// age-based archive_stalled alert does not auto-resolve for healthTTL and
// then reopen next tick — a flap the failure counters alone cannot see. err
// is always the error of the computation that produced this entry, even when
// since came from an earlier one.
type behindEntry struct {
	since *time.Time
	err   error
	at    time.Time
}

// HealthView implements domain.ArchiveHealthSource over destination rows
// and the env destination, adding the behind-gauge from Floor.
//
// Destination rows are read live on every call — they are single-row primary
// key reads and they carry the failure counters a banner must not lag behind.
// Only BehindSince is cached, per org, for healthTTL — result or error.
type HealthView struct {
	Dests     domain.ArchiveDestStore
	Env       *domain.ArchiveDest
	EnvHealth *EnvHealth
	Source    domain.LogArchiveSource
	Manifest  domain.ArchiveManifest
	Projects  ProjectLister
	Resolver  *Resolver
	SealLag   time.Duration
	// Entitled reports whether an org's plan includes the archive, or an
	// error when that could not be determined. nil means every org is
	// entitled.
	//
	// A lookup error is returned as ListArchiveHealth's own error — the
	// trigger then pages archive_health_unknown and the banner shows
	// "status unknown" — never treated as "not entitled" (false, nil),
	// which reads as (nil, nil) and would auto-resolve an open
	// stalled/lost alert on a single metadata-DB blip. Only a confirmed
	// (false, nil) returns (nil, nil) with no destination read at all: an
	// unentitled org must not be shown a BehindSince gauge computed from
	// rows the worker never archives, nor any destination row read on its
	// behalf — a saas_starter org otherwise ages into a false "archive
	// stalled" alert.
	Entitled func(orgID domain.OrgID) (bool, error)

	// now is the clock, injectable by tests. nil means time.Now().UTC().
	now func() time.Time

	mu     sync.Mutex
	behind map[domain.OrgID]behindEntry
}

func (v *HealthView) clock() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now().UTC()
}

// cachedBehind returns the org's BehindSince, computing it at most once per
// healthTTL. The lock guards the map only, never the queries: holding it
// across them queued every page load behind one slow computation. Two
// concurrent misses may both compute; both answers are right.
//
// Two rules on a computation that errors (finding 2):
//   - context.Canceled / context.DeadlineExceeded (an aborted /logs page
//     load, not a destination problem) is never cached: it is returned as
//     is, uncached, so the next call — almost certainly with a live context —
//     recomputes immediately instead of reusing "status unknown" for
//     healthTTL.
//   - any other error keeps the previous entry's good BehindSince in the new
//     cache entry (behindEntry), so an age-based stall stays visible across
//     the error instead of flapping.
func (v *HealthView) cachedBehind(ctx context.Context, orgID domain.OrgID) (*time.Time, error) {
	now := v.clock()
	v.mu.Lock()
	e, ok := v.behind[orgID]
	v.mu.Unlock()
	if ok && now.Sub(e.at) < healthTTL {
		return e.since, e.err
	}
	since, err := v.computeBehind(ctx, orgID, now)
	if err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return since, err
	}
	if err != nil && since == nil && ok {
		since = e.since
	}
	v.mu.Lock()
	if v.behind == nil {
		v.behind = map[domain.OrgID]behindEntry{}
	}
	v.behind[orgID] = behindEntry{since: since, err: err, at: now}
	v.mu.Unlock()
	return since, err
}

// computeBehind is the oldest Floor across the org's archived streams.
func (v *HealthView) computeBehind(ctx context.Context, orgID domain.OrgID, now time.Time) (*time.Time, error) {
	if v.Source == nil || v.Manifest == nil || v.Projects == nil || v.Resolver == nil {
		return nil, nil
	}
	pids, err := v.Projects.ListProjectIDs(ctx, orgID)
	if err != nil {
		return nil, err
	}
	var oldest *time.Time
	for _, pid := range pids {
		d, err := v.Resolver.Resolve(ctx, orgID, pid)
		if err != nil {
			return nil, err
		}
		for _, c := range logCategories {
			if !d.ArchivesCategory(c) {
				continue
			}
			start, ok, err := Floor(ctx, v.Source, v.Manifest, orgID, pid, c, now, v.SealLag)
			if err != nil {
				return nil, fmt.Errorf("archive state of %s/%s: %w", pid, c, err)
			}
			if ok && (oldest == nil || start.Before(*oldest)) {
				s := start
				oldest = &s
			}
		}
	}
	return oldest, nil
}

func (v *HealthView) ListArchiveHealth(ctx context.Context, orgID domain.OrgID) ([]domain.ArchiveHealth, error) {
	if v.Entitled != nil {
		ok, err := v.Entitled(orgID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
	}
	var out []domain.ArchiveHealth
	seenRow := false
	if v.Dests != nil {
		if d, err := v.Dests.GetArchiveDest(ctx, orgID, ""); err != nil {
			return nil, err
		} else if d != nil && d.Enabled {
			seenRow = true
			out = append(out, domain.ArchiveHealth{OrgID: orgID, ProjectID: "", Source: "org",
				LastSuccessAt: d.LastSuccessAt, LastError: d.LastError, ConsecutiveFailures: d.ConsecutiveFailures,
				LostHours: LostHoursFromError(d.LastError)})
		}
	}
	if !seenRow && v.Env != nil && v.Env.Enabled && v.EnvHealth != nil {
		out = append(out, v.EnvHealth.Get(orgID))
	}
	// Project-level rows: a project with its own destination is a distinct
	// entry, separate from the org default, so a stalled project row is
	// visible on its own rather than folded into (or hidden behind) the org
	// entry above.
	//
	// A read error here (the project list itself, or one project's
	// GetArchiveDest) used to be swallowed — continue == skip, and with
	// project-only destinations a persistent error yielded (nil, nil):
	// nothing visible on /logs at all. Now every other project is still
	// read, and the first such error is kept and returned alongside
	// whatever rows were read fine (partial-result contract), wrapped with
	// which project it was.
	var rowErr error
	if v.Projects != nil && v.Dests != nil {
		pids, err := v.Projects.ListProjectIDs(ctx, orgID)
		if err != nil {
			rowErr = fmt.Errorf("list projects: %w", err)
		}
		for _, pid := range pids {
			d, err := v.Dests.GetArchiveDest(ctx, orgID, pid)
			if err != nil {
				if rowErr == nil {
					rowErr = fmt.Errorf("project %s destination: %w", pid, err)
				}
				continue
			}
			if d == nil || !d.Enabled {
				continue
			}
			out = append(out, domain.ArchiveHealth{OrgID: orgID, ProjectID: pid, Source: "project",
				LastSuccessAt: d.LastSuccessAt, LastError: d.LastError, ConsecutiveFailures: d.ConsecutiveFailures,
				LostHours: LostHoursFromError(d.LastError)})
		}
	}
	if len(out) == 0 {
		return nil, rowErr
	}
	// The gauge is org-wide and attributed to the first entry, as before. A
	// failure to compute it is returned, never swallowed (spec D6): callers
	// show "status unknown" rather than a healthy-looking empty gauge. The
	// rows already read above are real destination state (failure counts,
	// last error) and are returned alongside the error rather than
	// discarded: one unsealable secret or one seek blip must not hide every
	// destination's actionable diagnostics for healthTTL.
	since, err := v.cachedBehind(ctx, orgID)
	out[0].BehindSince = since
	if rowErr != nil {
		if err != nil {
			err = errors.Join(rowErr, err)
		} else {
			err = rowErr
		}
	}
	return out, err
}
