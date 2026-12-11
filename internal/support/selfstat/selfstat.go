// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package selfstat holds the in-process diagnostic state a support bundle
// reports: how often each log call site fired, and when each worker last ran.
//
// Everything here is safe by construction rather than by filtering. The log
// tap keeps a source location and a counter and never retains a message byte.
// A heartbeat keeps an error's Go *type* and never its text. That matters
// because this codebase logs interpolated values — internal/retention/pruner.go:99
// is log.Printf("retention: prune org %s: %v", orgID, err) — so any design
// that stored rendered text would put org IDs into a file we ship to a vendor.
package selfstat

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
	"time"
)

var startedAt = time.Now()

// StartedAt is when this process began. Counts below are since then, which is
// itself diagnostic: small numbers next to a recent start mean a crash loop.
func StartedAt() time.Time { return startedAt }

// LogSite is one source location and how often it logged.
type LogSite struct {
	Site  string    `json:"site"`
	Count int64     `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// LogTap is an io.Writer for log.SetOutput that counts by call site.
type LogTap struct {
	mu    sync.Mutex
	sites map[string]*LogSite
	now   func() time.Time
}

// NewLogTap returns a tap with no counted sites.
func NewLogTap() *LogTap {
	return &LogTap{sites: map[string]*LogSite{}, now: time.Now}
}

// Log is the process-wide tap. main installs it; see Task 7.
var Log = NewLogTap()

// Write extracts the "file.go:NN" token that log.Lshortfile puts after the
// timestamp, counts it, and discards the rest of the line unread. There is
// deliberately no code path here that stores p beyond that token.
func (t *LogTap) Write(p []byte) (int, error) {
	t.Count(extractSite(p))
	return len(p), nil
}

// Count records one log call at site ("file.go:NN"). The slog handler in
// internal/selflog calls it with the site taken from the record's PC; Write
// calls it with the site parsed from a log-package line. No text is kept
// either way.
func (t *LogTap) Count(site string) {
	if site == "" {
		return
	}
	now := t.now()
	t.mu.Lock()
	s, ok := t.sites[site]
	if !ok {
		s = &LogSite{Site: site, First: now}
		t.sites[site] = s
	}
	s.Count++
	s.Last = now
	t.mu.Unlock()
}

// extractSite finds the first "name.go:123:" token in the line.
func extractSite(p []byte) string {
	const marker = ".go:"
	i := bytes.Index(p, []byte(marker))
	if i < 0 {
		return ""
	}
	start := i
	for start > 0 && p[start-1] != ' ' && p[start-1] != '/' {
		start--
	}
	rest := p[i+len(marker):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return ""
	}
	return string(p[start : i+len(marker)+end])
}

// Snapshot returns the counted sites, ordered by count descending.
func (t *LogTap) Snapshot() []LogSite {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]LogSite, 0, len(t.sites))
	for _, s := range t.sites {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// BeatRecord is one worker's last completed pass.
type BeatRecord struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
	// ErrType is the Go type of the error the pass ended with, empty on
	// success. A type name is static text written by us; an error message is
	// not, and may quote an org ID or a row value.
	ErrType string           `json:"err_type,omitempty"`
	Fields  map[string]int64 `json:"fields,omitempty"`
}

var (
	beatMu sync.Mutex
	beats  = map[string]BeatRecord{}
	nowFn  = time.Now
)

// Beat records that a worker finished a pass. Call it at the end of a tick,
// on both the success and the failure path.
func Beat(name string, err error, fields map[string]int64) {
	// Clone: the caller may keep and mutate its map between ticks, and a
	// stored reference would then be read by Beats() while it changes — an
	// unsynchronized map read/write, which aborts the process.
	rec := BeatRecord{Name: name, At: nowFn(), Fields: cloneFields(fields)}
	if err != nil {
		rec.ErrType = fmt.Sprintf("%T", err)
	}
	beatMu.Lock()
	beats[name] = rec
	beatMu.Unlock()
}

// Beats returns the latest pass per worker, ordered by name.
func Beats() []BeatRecord {
	beatMu.Lock()
	defer beatMu.Unlock()
	out := make([]BeatRecord, 0, len(beats))
	for _, b := range beats {
		// Clone again on the way out: a caller mutating the map it gets back
		// must not corrupt stored state or race a concurrent Beat.
		b.Fields = cloneFields(b.Fields)
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// cloneFields returns an independent copy of fields, or nil if fields is
// empty. Both Beat and Beats use it so that neither the stored BeatRecord
// nor a value handed back to a caller ever shares map storage with anyone
// else.
func cloneFields(fields map[string]int64) map[string]int64 {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]int64, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	return out
}
