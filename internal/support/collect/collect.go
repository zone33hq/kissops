// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package collect gathers the files that go into a support bundle.
//
// This is the impure half of the support feature: it holds the storage handle
// and reads the process. internal/support stays free of both so the analyzer
// can be hosted anywhere.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/support"
)

// Deps is everything a collector may read. A nil DB means degraded mode: the
// app failed to start, and the bundle carries what can still be observed.
type Deps struct {
	Build      support.Generator
	DeployMode string
	Dialect    string
	InstallID  string
	DB         *sqlstore.DB
	Profiles   ProfileSource
	Environ    []string
	Now        func() time.Time
	// SkipIntegrityCheck is set by the live Instance page: PRAGMA
	// integrity_check scans the whole database on the single SQLite
	// connection, so running it on every page load would block ingest and
	// every other page for as long as the scan takes. A downloaded support
	// bundle is an explicit operator action and leaves this false, so it
	// still runs the pragma.
	SkipIntegrityCheck bool
}

// ProfileSource reads the storage profile the scanner already persisted.
//
// Deliberately the stored profile rather than a live scan: ProfileStorage
// walks dbstat and takes roughly two minutes on a 3.9 GB database
// (internal/storage/sqlstore/dbstat.go:40). A support bundle is generated
// on a box that is usually already in trouble — often with the single
// SQLite connection contended — so a collector that runs a full-database
// scan would make the incident it is diagnosing worse. The persisted row
// carries the same per-table numbers plus a CapturedAt saying how stale
// they are.
type ProfileSource interface {
	LatestStorageProfile(ctx context.Context) (*domain.StorageProfile, error)
}

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Collector produces one file. Its error is recorded and the bundle continues.
type Collector struct {
	Name string
	Fn   func(ctx context.Context, d Deps) ([]byte, error)
}

// Failure records a collector that did not produce its file.
//
// Only the error's Go type is kept. An error string may quote an org ID, a
// row value or a connection URL; a type name is static text written by us.
// The full error is printed to stderr by the caller, so the operator sees it
// on their own terminal — it simply does not travel.
type Failure struct {
	Collector string `json:"collector"`
	ErrType   string `json:"err_type"`
}

// Gather runs every collector and returns the files plus whatever failed.
func Gather(ctx context.Context, d Deps) (map[string][]byte, []Failure) {
	return gatherWith(ctx, d, All())
}

// All is every collector, process-level first.
func All() []Collector {
	return append(processCollectors(), dbCollectors()...)
}

func gatherWith(ctx context.Context, d Deps, cs []Collector) (map[string][]byte, []Failure) {
	files := map[string][]byte{}
	var failures []Failure
	for _, c := range cs {
		body, err := c.Fn(ctx, d)
		if err != nil {
			if _, ok := err.(skipped); ok {
				continue
			}
			failures = append(failures, Failure{Collector: c.Name, ErrType: fmt.Sprintf("%T", err)})
			continue
		}
		files[c.Name] = body
	}
	if len(failures) > 0 {
		if body, err := json.MarshalIndent(failures, "", "  "); err == nil {
			files["errors.json"] = body
		}
	}
	return files, failures
}

func jsonFile(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }

// InstallID is the stable per-install identifier the fingerprint is derived
// from. The hostname is enough: it is stable across restarts, it correlates
// repeat bundles from one box, and Fingerprint HMACs it before it is written,
// so the bundle never carries it. Deliberately not an org ID — that would tie
// the identifier to a tenant, which is the thing a bundle must not name.
func InstallID() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "unknown"
}

// withChecks analyzes the collected files and returns them with checks.json
// added. The bundle carries its own diagnosis so that whoever opens it later
// sees what the box concluded about itself at the moment of collection.
func withChecks(files map[string][]byte, m support.Manifest) map[string][]byte {
	parsed := &support.Parsed{Manifest: m, Files: files}
	report := support.Analyze(parsed, m.GeneratedAt)
	if body, err := json.MarshalIndent(report, "", "  "); err == nil {
		files["checks.json"] = body
	}
	return files
}

// Build gathers a bundle and returns its files, its manifest and whatever
// failed. It is the single assembly path: the CLI and the HTTP download both
// call it, so the two cannot drift into producing different bundles.
//
// source is "cli" or "server" and decides whether the worker-heartbeat rules
// mean anything — a one-shot CLI starts no workers, so their absence there is
// not evidence. degraded says the application did not start; the reason stays
// with the caller, because it can quote a database URL.
func Build(ctx context.Context, d Deps, source string, degraded bool) (map[string][]byte, support.Manifest, []Failure) {
	files, failures := Gather(ctx, d)

	// After Gather, never before: clock_skew fires on a heartbeat dated after
	// GeneratedAt, so stamping the manifest first would invert it.
	m := support.Manifest{
		SchemaVersion: support.SchemaVersion,
		GeneratedAt:   d.now(),
		Fingerprint:   support.Fingerprint(d.InstallID),
		Generator:     d.Build,
		Source:        source,
		Degraded:      degraded,
	}
	return withChecks(files, m), m, failures
}
