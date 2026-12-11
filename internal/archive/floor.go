// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// SealedHour returns the UTC hour ts falls in and whether that hour is
// sealed: it closed at or before the horizon, now minus sealLag truncated to
// the hour. This is the rule the GROUP BY used; one copy of it now.
func SealedHour(ts, now time.Time, sealLag time.Duration) (time.Time, bool) {
	hour := ts.UTC().Truncate(time.Hour)
	horizon := now.UTC().Add(-sealLag).Truncate(time.Hour)
	return hour, !hour.Add(time.Hour).After(horizon)
}

// Floor is the start of the oldest sealed hour of one stream that is not in
// the manifest yet. The cursor is the end of the newest manifest row: the
// worker archives in order, so everything before it is archived. Cost: one
// primary-key read and one index seek, whatever the size of the hot store.
// ok is false when the stream is up to date.
func Floor(ctx context.Context, src domain.LogArchiveSource, man domain.ArchiveManifest,
	orgID domain.OrgID, pid domain.ProjectID, cat string, now time.Time, sealLag time.Duration) (time.Time, bool, error) {
	var cursor time.Time
	last, err := man.LastArchiveObject(ctx, orgID, pid, cat)
	if err != nil {
		return time.Time{}, false, err
	}
	if last != nil {
		cursor = last.End()
	}
	ts, found, err := src.NextLogAt(ctx, orgID, pid, cat, cursor)
	if err != nil || !found {
		return time.Time{}, false, err
	}
	hour, sealed := SealedHour(ts, now, sealLag)
	if !sealed {
		return time.Time{}, false, nil
	}
	return hour, true, nil
}

// logCategories is every log category, in the order streams are walked.
var logCategories = []string{"audit", "access", "app"}
