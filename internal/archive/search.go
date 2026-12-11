// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Budget caps one cold search. Every cap that trips is reported in
// ScanStats.Truncated with a reason; a capped scan never looks complete.
type Budget struct {
	MaxObjects int
	MaxBytes   int64
	Timeout    time.Duration
	MaxRows    int
}

// searchConcurrency is how many objects are fetched at once.
const searchConcurrency = 4

// Search reads the manifest for the window, newest hour first, then scans
// objects four at a time until the rows, objects, bytes or time budget is
// spent. Rows come back newest first. No database connection is held while
// the bucket is read: the manifest query completes before the first GET.
func Search(ctx context.Context, manifest domain.ArchiveManifest, open func(domain.ArchiveDest) (domain.ObjectStore, error),
	dest domain.ArchiveDest, q domain.ArchiveQuery, f domain.RowFilter, b Budget) ([]domain.LogEvent, domain.ScanStats, error) {

	start := time.Now()
	var stats domain.ScanStats
	objs, err := manifest.ListArchiveObjects(ctx, q)
	if err != nil {
		return nil, stats, err
	}
	if len(objs) == 0 {
		stats.CoveredFrom = q.Since
		return nil, stats, nil
	}
	sort.Slice(objs, func(i, j int) bool { return objs[i].Start().After(objs[j].Start()) })
	if b.MaxObjects > 0 && len(objs) > b.MaxObjects {
		stats.Truncated = true
		stats.TruncatedReason = fmt.Sprintf("stopped after %d objects", b.MaxObjects)
		objs = objs[:b.MaxObjects]
	}
	store, err := open(dest)
	if err != nil {
		return nil, stats, err
	}
	if b.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b.Timeout)
		defer cancel()
	}

	type result struct {
		idx     int
		rows    []domain.LogEvent
		bytes   int64
		missing bool
		err     error
	}
	results := make([]result, len(objs))
	var (
		mu        sync.Mutex
		bytesRead int64
		matches   int
		stop      bool
	)
	sem := make(chan struct{}, searchConcurrency)
	var wg sync.WaitGroup
	for i, o := range objs {
		mu.Lock()
		over := stop || (b.MaxBytes > 0 && bytesRead >= b.MaxBytes) || (b.MaxRows > 0 && matches >= b.MaxRows)
		mu.Unlock()
		if over || ctx.Err() != nil {
			results[i] = result{idx: i, err: context.Canceled}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, o domain.ArchiveObject) {
			defer wg.Done()
			defer func() { <-sem }()
			r := result{idx: i}
			rc, size, err := store.Get(ctx, o.ObjectKey)
			if err != nil {
				if isNotFound(err) {
					r.missing = true
				} else {
					r.err = err
				}
				results[i] = r
				return
			}
			r.bytes = size
			_, r.err = ScanJSONL(rc, f, func(e domain.LogEvent) bool {
				e.OrgID, e.ProjectID, e.Category = o.OrgID, o.ProjectID, o.Category
				r.rows = append(r.rows, e)
				mu.Lock()
				matches++
				done := b.MaxRows > 0 && matches >= b.MaxRows
				if done {
					stop = true
				}
				mu.Unlock()
				return !done
			})
			rc.Close()
			mu.Lock()
			bytesRead += size
			mu.Unlock()
			results[i] = r
		}(i, o)
	}
	wg.Wait()

	var out []domain.LogEvent
	coveredIdx := -1
	for i, r := range results {
		if r.err == context.Canceled {
			if !stats.Truncated {
				stats.Truncated = true
				stats.TruncatedReason = fmt.Sprintf("stopped after %d matching rows or %d MB", b.MaxRows, b.MaxBytes>>20)
			}
			break
		}
		if r.err != nil && ctx.Err() != nil {
			stats.Truncated = true
			stats.TruncatedReason = fmt.Sprintf("stopped after %s", b.Timeout)
			break
		}
		if r.missing {
			stats.ObjectsMissing++
			coveredIdx = i
			continue
		}
		if r.err != nil {
			// One unreadable object (a transient 403, a truncated download, a
			// corrupt line) must not void the whole window: count it, keep its
			// key for the header, and carry on. The rows it would have held
			// are simply not in the result, and the header says so.
			stats.ObjectsFailed++
			stats.FailedKeys = append(stats.FailedKeys, objs[i].ObjectKey)
			slog.Warn("archive: search object failed, excluded from results", "object", objs[i].ObjectKey, "err", r.err)
			coveredIdx = i
			continue
		}
		stats.ObjectsScanned++
		stats.BytesRead += r.bytes
		out = append(out, r.rows...)
		coveredIdx = i
	}
	if b.MaxRows > 0 && matches >= b.MaxRows && !stats.Truncated {
		stats.Truncated = true
		stats.TruncatedReason = fmt.Sprintf("stopped after %d matching rows", b.MaxRows)
	}
	if b.MaxBytes > 0 && bytesRead >= b.MaxBytes && !stats.Truncated {
		stats.Truncated = true
		stats.TruncatedReason = fmt.Sprintf("stopped after %d MB", b.MaxBytes>>20)
	}
	if coveredIdx >= 0 {
		stats.CoveredFrom = objs[coveredIdx].Start()
		if !stats.Truncated && stats.CoveredFrom.After(q.Since) {
			stats.CoveredFrom = q.Since
		}
	} else {
		stats.CoveredFrom = q.Until
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	if b.MaxRows > 0 && len(out) > b.MaxRows {
		out = out[:b.MaxRows]
	}
	stats.Matches = len(out)
	stats.Elapsed = time.Since(start)
	return out, stats, nil
}

// ContextFromObject returns the n rows before and after the row at `at`
// within one object, the row itself in the middle, in ts order.
func ContextFromObject(ctx context.Context, store domain.ObjectStore, o domain.ArchiveObject, at time.Time, n int) ([]domain.LogEvent, error) {
	rc, _, err := store.Get(ctx, o.ObjectKey)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var all []domain.LogEvent
	if _, err := ScanJSONL(rc, domain.RowFilter{}, func(e domain.LogEvent) bool {
		all = append(all, e)
		return true
	}); err != nil && err != io.EOF {
		return nil, err
	}
	idx := sort.Search(len(all), func(i int) bool { return !all[i].Timestamp.Before(at) })
	if idx >= len(all) {
		idx = len(all) - 1
	}
	lo, hi := idx-n, idx+n+1
	if lo < 0 {
		lo = 0
	}
	if hi > len(all) {
		hi = len(all)
	}
	return all[lo:hi], nil
}
