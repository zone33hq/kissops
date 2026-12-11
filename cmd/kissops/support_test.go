// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/support"
)

func fixedTime() time.Time {
	return time.Date(2026, 9, 12, 14, 30, 0, 0, time.UTC)
}

// bundleFileNames is for failure messages: naming what the bundle actually
// holds is what makes a self-contradiction obvious in the test output.
func bundleFileNames(p *support.Parsed) []string {
	names := make([]string, 0, len(p.Files))
	for name := range p.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func testManifestForCmd() support.Manifest {
	return support.Manifest{SchemaVersion: support.SchemaVersion, GeneratedAt: fixedTime()}
}

func TestWriteBundleProducesAReadableFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.tar.gz")

	if err := writeBundleTo(path, map[string][]byte{"runtime.json": []byte("{}")}, testManifestForCmd()); err != nil {
		t.Fatalf("writeBundleTo: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
		t.Fatal("not gzip")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600 — a bundle is written into whatever directory the operator ran from", fi.Mode().Perm())
	}
}

// TestDegradedBundleFingerprintIsNotEmpty pins the fix for a real regression:
// installID() was only assigned in the app.Build success branch, so every
// degraded bundle from every install hashed to the same Fingerprint("").
// The fingerprint exists precisely to correlate repeat bundles from one box,
// and a degraded install is exactly when an operator sends several in a row.
func TestDegradedBundleFingerprintIsNotEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.tar.gz")

	// A SQLitePath under a directory that does not exist fails app.Build
	// deterministically, without needing any other config.
	cfg := app.Config{SQLitePath: filepath.Join(dir, "no-such-subdir", "x.db")}
	if code := runSupportBundle(context.Background(), cfg, path, false, nil); code != 1 {
		t.Fatalf("runSupportBundle exit = %d, want 1 (app.Build must fail here)", code)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	parsed, err := support.Parse(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if parsed.Manifest.Fingerprint == "" || parsed.Manifest.Fingerprint == support.Fingerprint("") {
		t.Fatalf("degraded manifest fingerprint = %q, want a non-empty, hostname-derived value", parsed.Manifest.Fingerprint)
	}
}

func TestRenderReportNamesFailuresFirst(t *testing.T) {
	r := support.Report{Findings: []support.Finding{
		{Rule: "clock_skew", Status: support.StatusOK},
		{Rule: "migration_gap", Status: support.StatusFail, Detail: "missing: [20]", Remedy: "Restart the server."},
	}}
	var buf bytes.Buffer
	renderReport(&buf, r)
	out := buf.String()

	if !strings.Contains(out, "migration_gap") || !strings.Contains(out, "Restart the server.") {
		t.Fatalf("report omits the failure or its remedy:\n%s", out)
	}
	if strings.Index(out, "migration_gap") > strings.Index(out, "clock_skew") {
		t.Fatalf("failures must print before the passing rules:\n%s", out)
	}
}

// TestRenderCheckReportShowsAppBuildFailure pins the fix for a real
// regression: a box whose app.Build fails outright had every rule report
// StatusOK (no file to read means nothing to complain about), so the check
// printed a clean bill of health for the one box that most needs a warning.
//
// app_build is now a rule, fed by Manifest.Degraded, so the failure line
// comes out of the report itself. The one thing the report cannot carry is
// why — that is printed from the error, on this terminal only.
func TestRenderCheckReportShowsAppBuildFailure(t *testing.T) {
	r := support.Report{Findings: []support.Finding{
		{Rule: "app_build", Status: support.StatusFail, Detail: "the application did not start", Remedy: "Read the terminal."},
		{Rule: "migration_gap", Status: support.StatusOK},
	}}
	var buf bytes.Buffer
	renderCheckReport(&buf, errors.New("ping: unable to open database file"), r)
	out := buf.String()

	if !strings.Contains(out, "[FAIL] app_build") {
		t.Fatalf("missing the app_build failure line:\n%s", out)
	}
	if !strings.Contains(out, "unable to open database file") {
		t.Fatalf("the real reason did not reach stdout:\n%s", out)
	}
	if strings.Index(out, "app_build") > strings.Index(out, "migration_gap") {
		t.Fatalf("failures must print before the passing rules:\n%s", out)
	}
}

// TestRenderReportDoesNotCountUnevaluatedRulesAsPasses is the printed half of
// the "seven checks passed" defect. Five of the seven rules on a CLI bundle
// have no input to read; listing them on the [OK] line told the operator
// their install had been checked and was fine.
func TestRenderReportDoesNotCountUnevaluatedRulesAsPasses(t *testing.T) {
	r := support.Report{Findings: []support.Finding{
		{Rule: "migration_gap", Status: support.StatusOK},
		{Rule: "schema_drift", Status: support.StatusOK},
		{Rule: "prune_stall", Status: support.StatusUnknown, Detail: "not evaluated: heartbeats are process-local"},
		{Rule: "volume_perms", Status: support.StatusUnknown, Detail: "not evaluated: no integrity_check"},
	}}
	var buf bytes.Buffer
	renderReport(&buf, r)
	out := buf.String()

	okLine := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "[OK]") {
			okLine = line
		}
	}
	if okLine == "" {
		t.Fatalf("no [OK] line at all:\n%s", out)
	}
	for _, unevaluated := range []string{"prune_stall", "volume_perms"} {
		if strings.Contains(okLine, unevaluated) {
			t.Fatalf("%q is listed as passing but was never evaluated: %q", unevaluated, okLine)
		}
		if !strings.Contains(out, "[SKIP] "+unevaluated) {
			t.Fatalf("%q is missing from the not-evaluated section:\n%s", unevaluated, out)
		}
	}
	if !strings.Contains(out, "2 passed, 2 not evaluated") {
		t.Fatalf("the counts must be stated outright, so seven passes cannot be confused with two:\n%s", out)
	}
}

// TestRenderCheckReportStaysCleanWhenTheAppBuilt is the negative case: no
// app_build line when there is nothing to report about the build itself.
func TestRenderCheckReportStaysCleanWhenTheAppBuilt(t *testing.T) {
	r := support.Report{Findings: []support.Finding{{Rule: "migration_gap", Status: support.StatusOK}}}
	var buf bytes.Buffer
	renderCheckReport(&buf, nil, r)
	if out := buf.String(); strings.Contains(out, "app_build") {
		t.Fatalf("app_build line printed with no build error:\n%s", out)
	}
}

// TestCheckOnlyExitsNonZeroWhenAppFailsToBuild is the end-to-end version of
// the same regression: runSupportBundle(checkOnly=true) must fail the
// process, not just the printed report, on a box that cannot start.
func TestCheckOnlyExitsNonZeroWhenAppFailsToBuild(t *testing.T) {
	dir := t.TempDir()
	// Same deterministic Build failure as TestDegradedBundleFingerprintIsNotEmpty.
	cfg := app.Config{SQLitePath: filepath.Join(dir, "no-such-subdir", "x.db")}
	if code := runSupportBundle(context.Background(), cfg, filepath.Join(dir, "b.tar.gz"), true, nil); code != 1 {
		t.Fatalf("checkOnly exit = %d, want 1 when app.Build fails", code)
	}
}

// TestCheckOnlyStaysZeroWhenTheAppBuilds is the healthy counterpart: a
// database a normal boot has already migrated must still check out clean.
// runSupportBundle forces NoMigrate, so the database has to be migrated
// before the check runs against it — exactly the real install this command
// is meant for.
func TestCheckOnlyStaysZeroWhenTheAppBuilds(t *testing.T) {
	dir := t.TempDir()
	cfg := app.Config{
		SQLitePath:     filepath.Join(dir, "x.db"),
		CookieSecret:   []byte("01234567890123456789012345678901"),
		InitAdminEmail: "e2e@example.com",
		InitAdminPass:  "change-me-please",
	}
	c, err := app.Build(context.Background(), cfg)
	if err != nil {
		t.Fatalf("pre-migrate app.Build: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if code := runSupportBundle(context.Background(), cfg, filepath.Join(dir, "b.tar.gz"), true, nil); code != 0 {
		t.Fatalf("checkOnly exit = %d, want 0 when the app builds", code)
	}
}

// TestDegradedBundleReportsItsOwnDegradation is the end-to-end regression
// test for the worst defect this feature had.
//
// Before the fix, `SQLITE_PATH=/nonexistent-dir/x.db kissops
// support-bundle` produced a tarball whose checks.json read
// `"status": "ok"` seven times. The [FAIL] app_build line existed only on
// stdout, and there was no errors.json either, because the database
// collectors return skipped rather than failed. The operator on the
// air-gapped box — the one person this whole feature exists for — hands the
// vendor a file asserting the install is healthy.
//
// The bundle now has to say so itself, and must still not say why.
func TestDegradedBundleReportsItsOwnDegradation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.tar.gz")

	// A path under a directory that does not exist: the database file is
	// absent, so collection goes degraded without creating anything.
	dbPath := filepath.Join(dir, "no-such-subdir", "x.db")
	cfg := app.Config{SQLitePath: dbPath}
	if code := runSupportBundle(context.Background(), cfg, path, false, nil); code != 1 {
		t.Fatalf("runSupportBundle exit = %d, want 1", code)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	parsed, err := support.Parse(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !parsed.Manifest.Degraded {
		t.Fatal("manifest.degraded = false on a bundle collected without an application")
	}

	var report support.Report
	checks, ok := parsed.Files["checks.json"]
	if !ok {
		t.Fatal("checks.json missing")
	}
	if err := json.Unmarshal(checks, &report); err != nil {
		t.Fatalf("checks.json is not a Report: %v", err)
	}
	if !report.Failed() {
		t.Fatalf("checks.json says nothing failed on a box whose application never started:\n%s", checks)
	}
	for _, f := range report.Findings {
		if f.Rule == "app_build" && f.Status != support.StatusFail {
			t.Errorf("app_build = %s, want fail", f.Status)
		}
		if f.Status == support.StatusOK && f.Rule != "app_build" {
			t.Errorf("rule %q reports ok in a bundle that collected no database files at all", f.Rule)
		}
	}

	// The redaction guarantee, which this fix must not weaken: the bundle
	// records *that* collection was degraded and never *why*. The reason
	// names the database path.
	for name, file := range parsed.Files {
		if bytes.Contains(file, []byte(dbPath)) || bytes.Contains(file, []byte("no-such-subdir")) {
			t.Errorf("%s quotes the database path — the reason belongs on the terminal, not in the bundle", name)
		}
	}
}

// TestSupportBundleDoesNotCreateTheDatabase pins a read-only guarantee the
// flag help already claimed ("writing nothing"). The SQLite driver creates
// the file on open, so pointing SQLITE_PATH at a path that does not exist
// used to leave a 4096-byte empty database behind — and then diagnose the
// "no such table: orgs" it had just manufactured. On a box whose bind mount
// failed to mount, that writes an empty database over the mount point, which
// is the volume_perms trap this feature exists to find.
func TestSupportBundleDoesNotCreateTheDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "missing.db")

	for _, checkOnly := range []bool{true, false} {
		cfg := app.Config{SQLitePath: dbPath}
		if code := runSupportBundle(context.Background(), cfg, filepath.Join(dir, "b.tar.gz"), checkOnly, nil); code != 1 {
			t.Fatalf("checkOnly=%v exit = %d, want 1 (no database to read)", checkOnly, code)
		}
		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("checkOnly=%v created %s (stat err = %v) — a read-only diagnostic must not create the database it inspects",
				checkOnly, dbPath, err)
		}
	}
}

// TestConfigErrorIsTheDiagnosedCause pins the fix for a misdiagnosis. With
// COOKIE_SECRET too short the check used to report "[FAIL] app_build / check
// org: no such table: orgs" — a downstream symptom, on a database that is
// fine — because LoadConfig's error was logged at the call site and never
// reached runSupportBundle. The operator then goes and looks at the database.
func TestConfigErrorIsTheDiagnosedCause(t *testing.T) {
	dir := t.TempDir()
	cfgErr := errors.New("COOKIE_SECRET must be at least 32 bytes (set via env)")

	// A database that builds cleanly, so the only thing wrong is the config.
	cfg := app.Config{
		SQLitePath:     filepath.Join(dir, "x.db"),
		CookieSecret:   []byte("01234567890123456789012345678901"),
		InitAdminEmail: "e2e@example.com",
		InitAdminPass:  "change-me-please",
	}
	c, err := app.Build(context.Background(), cfg)
	if err != nil {
		t.Fatalf("pre-migrate app.Build: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	path := filepath.Join(dir, "b.tar.gz")
	if code := runSupportBundle(context.Background(), cfg, path, false, cfgErr); code != 1 {
		t.Fatalf("exit = %d, want 1 — a config that does not load means the app does not start", code)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	parsed, err := support.Parse(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !parsed.Manifest.Degraded {
		t.Fatal("manifest.degraded = false although the configuration never loaded")
	}
	for name, file := range parsed.Files {
		if bytes.Contains(file, []byte("COOKIE_SECRET must be")) {
			t.Errorf("%s carries the config error text — it stays on the terminal", name)
		}
	}

	// app.Build succeeded here — only the config failed — so the database
	// collectors ran and this bundle carries their files. app_build must not
	// describe it as one that collected nothing: that is a bundle
	// contradicting itself three lines apart, which is the defect the whole
	// StatusUnknown change exists to stop.
	var report support.Report
	if err := json.Unmarshal(parsed.Files["checks.json"], &report); err != nil {
		t.Fatalf("checks.json is not a Report: %v", err)
	}
	for _, f := range report.Findings {
		if f.Rule != "app_build" {
			continue
		}
		if f.Status != support.StatusFail {
			t.Errorf("app_build = %s, want fail — the install will not start", f.Status)
		}
		for _, lie := range []string{"no migration state", "no schema", "no storage statistics"} {
			if strings.Contains(f.Detail, lie) {
				t.Errorf("app_build claims %q while the bundle carries %v:\n  %s", lie, bundleFileNames(parsed), f.Detail)
			}
		}
	}
	for _, want := range []string{"migrations.json", "storage.json"} {
		if _, ok := parsed.Files[want]; !ok {
			t.Errorf("%s missing — app.Build succeeded, so the collectors should have run", want)
		}
	}

	var buf bytes.Buffer
	renderCheckReport(&buf, cfgErr, support.Report{Findings: []support.Finding{
		{Rule: "app_build", Status: support.StatusFail},
	}})
	if !strings.Contains(buf.String(), "COOKIE_SECRET must be at least 32 bytes") {
		t.Fatalf("the config error is not the printed cause:\n%s", buf.String())
	}
}
