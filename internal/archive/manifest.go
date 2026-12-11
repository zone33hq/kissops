// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// manifestLine is the bucket copy of one manifest row. Field names match
// the table columns so the two can be diffed by eye.
type manifestLine struct {
	OrgID      string `json:"org_id"`
	ProjectID  string `json:"project_id"`
	Category   string `json:"category"`
	Day        string `json:"day"`
	Hour       int    `json:"hour"`
	Bucket     string `json:"bucket"`
	ObjectKey  string `json:"object_key"`
	Format     string `json:"format"`
	RowCount   int64  `json:"row_count"`
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	PrevSHA256 string `json:"prev_sha256"`
	MinTS      string `json:"min_ts"`
	MaxTS      string `json:"max_ts"`
	WrittenAt  string `json:"written_at"`
}

// ManifestLine renders one manifest row as one JSON line.
func ManifestLine(o domain.ArchiveObject) ([]byte, error) {
	l := manifestLine{
		OrgID: string(o.OrgID), ProjectID: string(o.ProjectID), Category: o.Category,
		Day: o.DayString(), Hour: o.Hour, Bucket: o.Bucket, ObjectKey: o.ObjectKey, Format: o.Format,
		RowCount: o.RowCount, SizeBytes: o.SizeBytes, SHA256: o.SHA256, PrevSHA256: o.PrevSHA256,
		MinTS: o.MinTS.UTC().Format(tsLayout), MaxTS: o.MaxTS.UTC().Format(tsLayout),
		WrittenAt: o.WrittenAt.UTC().Format(tsLayout),
	}
	b, err := json.Marshal(&l)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteManifestDay writes the whole per-org, per-day manifest object from objs,
// one JSON line per object in (project, category, hour) order.
//
// It replaces an append that did GET-append-PUT: when that PUT failed the line
// was lost for good, because the next append re-read the object — without it —
// and appended only its own line. Rendering the day from the database rows
// instead makes every write self-healing: whatever failed last tick is in the
// object the next tick writes. Under Object Lock with versioning each PUT is a
// new locked version and the previous ones stay, so the day's object remains an
// append-only history of itself. The worker is the only writer, by lease.
func WriteManifestDay(ctx context.Context, store domain.ObjectStore, prefix string, orgID domain.OrgID, day time.Time, objs []domain.ArchiveObject) error {
	ordered := make([]domain.ArchiveObject, len(objs))
	copy(ordered, objs)
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.ProjectID != b.ProjectID {
			return a.ProjectID < b.ProjectID
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Hour < b.Hour
	})
	var buf bytes.Buffer
	for _, o := range ordered {
		line, err := ManifestLine(o)
		if err != nil {
			return err
		}
		buf.Write(line)
	}
	key := domain.ManifestKey(prefix, orgID, day)
	sum := sha256.Sum256(buf.Bytes())
	return store.Put(ctx, key, bytes.NewReader(buf.Bytes()), int64(buf.Len()), hex.EncodeToString(sum[:]), "application/x-ndjson")
}

func isNotFound(err error) bool {
	var s3err *S3Error
	return errors.As(err, &s3err) && (s3err.Status == 404 || s3err.Code == "NoSuchKey")
}

// chainKey groups objects into one hash chain.
func chainKey(o domain.ArchiveObject) string {
	return string(o.OrgID) + "/" + string(o.ProjectID) + "/" + o.Category
}
