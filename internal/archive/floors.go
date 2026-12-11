// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Guard computes, per org and per pass, how far prune may delete each log
// category: never past the oldest sealed hour that is not yet in the bucket,
// unless that hour is older than retention plus grace, in which case it is
// given up and reported.
type Guard struct {
	Source    domain.LogArchiveSource
	Manifest  domain.ArchiveManifest
	Projects  ProjectLister
	Resolver  *Resolver
	SealLag   time.Duration
	GraceDays int
	// Entitled reports whether an org's plan includes the archive, or an
	// error when that could not be determined. nil means every org is
	// entitled, which is what a self-hosted instance wants.
	//
	// A lookup error fails the guard closed: Floors returns it as its own
	// error, so the pruner's HoldLogs branch holds every log category this
	// pass. Returning (false, nil) on an error instead — "not entitled" —
	// would read as "no floors, prune normally" and let a single
	// metadata-DB blip prune an ENTITLED org's not-yet-archived hours with
	// no lost report. Only a confirmed (false, nil) skips the guard with no
	// floors and no lost report, the same as before: an unentitled org has
	// no destination to hold rows back for, so normal retention applies as
	// if archiving did not exist.
	Entitled func(orgID domain.OrgID) (bool, error)
}

// Floors returns category -> floor for the categories archived by at least
// one project of the org, and the floors that fell past grace and will be
// pruned unarchived this pass. One Floor per (project, archived category):
// a primary-key read and an index seek each.
func (g *Guard) Floors(ctx context.Context, orgID domain.OrgID, pol domain.RetentionPolicy, now time.Time) (map[string]time.Time, []domain.ArchiveFloor, error) {
	if g.Entitled != nil {
		ok, err := g.Entitled(orgID)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			return nil, nil, nil
		}
	}
	projects, err := g.Projects.ListProjectIDs(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	retention := map[string]int{"app": pol.AppLogDays, "access": pol.AccessLogDays, "audit": pol.AuditLogDays}
	out := map[string]time.Time{}
	var lost []domain.ArchiveFloor
	for _, pid := range projects {
		d, err := g.Resolver.Resolve(ctx, orgID, pid)
		if err != nil {
			return nil, nil, err
		}
		for _, c := range logCategories {
			if !d.ArchivesCategory(c) {
				continue
			}
			start, ok, err := Floor(ctx, g.Source, g.Manifest, orgID, pid, c, now, g.SealLag)
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				continue
			}
			cut := now.Add(-time.Duration(retention[c]) * 24 * time.Hour)
			grace := now.Add(-time.Duration(retention[c]+g.GraceDays) * 24 * time.Hour)
			if start.Before(grace) {
				// Given up: prune deletes up to the retention cutoff, so the
				// span from the floor to it is what is lost (empty hours
				// included — counting them exactly would mean scanning them).
				lost = append(lost, domain.ArchiveFloor{ProjectID: pid, Category: c, Start: start,
					Hours: int(cut.Sub(start) / time.Hour)})
				continue
			}
			if cur, ok := out[c]; !ok || start.Before(cur) {
				out[c] = start
			}
		}
	}
	if len(out) == 0 {
		return nil, lost, nil
	}
	return out, lost, nil
}
