// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/support/collect"
)

func writeBundleTo(path string, files map[string][]byte, m support.Manifest) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return support.Write(f, m, files)
}

// renderCheckReport prints everything support-bundle --check shows a human:
// the rule findings — which already carry app_build, because the manifest
// records whether collection was degraded — and then the one thing a bundle
// is not allowed to contain, the reason the application did not start.
//
// cause is printed here and only here. A startup error quotes the database
// URL, file path or org name it failed on, so it goes to this terminal and
// the server log and travels no further.
func renderCheckReport(w io.Writer, cause error, r support.Report) {
	renderReport(w, r)
	if cause != nil {
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "app_build — the reason, printed here and nowhere else:")
		fmt.Fprintf(w, "       %v\n", cause)
		fmt.Fprintln(w, "       (deliberately absent from the bundle: a startup error names the URL or path it failed on)")
	}
}

// renderReport prints a report for a human at a terminal: failures first,
// then warnings, then the rules that could not be evaluated, then a one-line
// tail for what actually passed, then the counts.
//
// The unevaluated rules get their own section because folding them into the
// pass tail is how a degraded check came to print "[OK] migration_gap,
// schema_drift, prune_stall, db_pool_wait, volume_perms, clock_skew,
// worker_silent" on a box where not one of those rules had any input to
// read. An operator has to be able to tell seven passes from two passes and
// five rules that never ran.
func renderReport(w io.Writer, r support.Report) {
	order := []support.Status{support.StatusFail, support.StatusWarn}
	for _, want := range order {
		for _, f := range r.Findings {
			if f.Status != want {
				continue
			}
			fmt.Fprintf(w, "[%s] %s\n", strings.ToUpper(string(f.Status)), f.Rule)
			if f.Detail != "" {
				fmt.Fprintf(w, "       %s\n", f.Detail)
			}
			if f.Remedy != "" {
				fmt.Fprintf(w, "       → %s\n", f.Remedy)
			}
		}
	}

	var passed []string
	unevaluated := 0
	for _, f := range r.Findings {
		if f.Status != support.StatusUnknown {
			continue
		}
		unevaluated++
		fmt.Fprintf(w, "[SKIP] %s — not evaluated\n", f.Rule)
		if f.Detail != "" {
			fmt.Fprintf(w, "       %s\n", f.Detail)
		}
	}
	for _, f := range r.Findings {
		if f.Status == support.StatusOK {
			passed = append(passed, f.Rule)
		}
	}
	if len(passed) > 0 {
		fmt.Fprintf(w, "[OK]   %s\n", strings.Join(passed, ", "))
	}
	fmt.Fprintf(w, "%d of %d checks ran: %d passed, %d not evaluated\n",
		len(r.Findings)-unevaluated, len(r.Findings), len(passed), unevaluated)
}

// runSupportBundle collects a bundle and returns a process exit code.
//
// It builds the app if it can and carries on if it cannot. A box whose
// migrations will not apply is precisely the box whose bundle matters, so a
// failed Build downgrades the bundle rather than aborting it — and records
// that in Manifest.Degraded, which the app_build rule turns into a visible
// failure inside checks.json.
//
// cfgErr is LoadConfig's error, or nil. It is threaded in rather than only
// logged at the call site because it is the real cause when it is set: with
// COOKIE_SECRET too short, app.Build fails again further downstream on a
// database that is perfectly healthy, and reporting that downstream symptom
// as the diagnosis sends the operator to the wrong place entirely.
//
// When checkOnly is true it writes nothing: it prints the report to stdout
// and returns 1 if anything failed — including the app never starting at
// all — so it is usable in a script on a box with no internet access: the
// rules are compiled into the binary.
func runSupportBundle(ctx context.Context, cfg app.Config, outPath string, checkOnly bool, cfgErr error) int {
	// A diagnostic command must not mutate schema. Without this, generating a
	// bundle on a box running a newer binary that has not yet restarted would
	// silently apply that binary's pending migrations — dangerous on a system
	// already suspected broken, and the reason migration_gap could never
	// observe a real gap: the check itself was healing it before it could be
	// read back.
	cfg.NoMigrate = true

	d := collect.Deps{
		Build:      support.Generator(app.BuildInfo()),
		DeployMode: cfg.DeployMode,
		InstallID:  collect.InstallID(),
		Environ:    os.Environ(),
		Now:        time.Now,
	}

	exit := 0
	var c *app.Container
	buildErr := missingSQLiteFile(cfg)
	if buildErr == nil {
		c, buildErr = app.Build(ctx, cfg)
	}
	// The configuration never loading is the cause; app.Build failing
	// afterwards is a symptom of it. Report the cause.
	cause := buildErr
	if cfgErr != nil {
		cause = cfgErr
	}
	if cause != nil {
		exit = 1
	}
	if buildErr != nil {
		// Printed, not collected: the message may name a database URL.
		log.Printf("support-bundle: app did not start (%v) — collecting a degraded bundle", buildErr)
	} else {
		defer c.Close()
		d.DB = c.Stores.DB
		d.Profiles = c.Meta
		if c.Stores.DB != nil {
			// sqlstore.Dialect is an interface (Name, Rebind, Greatest, ...),
			// not a string-kinded type, so it must go through Name() here —
			// string(c.Stores.DB.Dialect()) does not compile.
			d.Dialect = c.Stores.DB.Dialect().Name()
		}
	}

	// "cli": this bundle is collected by the one-shot support-bundle /
	// support-bundle --check command, which starts no workers, so
	// worker_silent must not treat their absent heartbeats as evidence. The
	// bundle has to carry the fact that it is degraded, or the analyzer
	// inside it has no way to know: the evidence is the absence of files,
	// and an absence reads the same as "nothing to report". The reason
	// stays out — see support.Manifest.Degraded.
	files, m, failures := collect.Build(ctx, d, "cli", cause != nil)
	for _, f := range failures {
		log.Printf("support-bundle: collector %s failed (%s)", f.Collector, f.ErrType)
	}

	if checkOnly {
		parsed := &support.Parsed{Manifest: m, Files: files}
		report := support.Analyze(parsed, m.GeneratedAt)
		renderCheckReport(os.Stdout, cause, report)
		if cause != nil || report.Failed() {
			return 1
		}
		return 0
	}

	path := outPath
	if path == "" {
		path = support.BundleFilename(m.GeneratedAt)
	}
	if err := writeBundleTo(path, files, m); err != nil {
		log.Printf("support-bundle: write %s: %v", path, err)
		return 1
	}
	fmt.Println(path)
	log.Printf("support-bundle: wrote %s (%d files, %d collectors failed)", path, len(files), len(failures))
	return exit
}

// missingSQLiteFile reports, as an error, that the configured SQLite database
// does not exist — so the caller can go degraded instead of opening it.
//
// A read-only diagnostic must not create what it is inspecting. The SQLite
// driver creates the file on open, and cfg.NoMigrate then leaves it empty, so
// the previous behaviour was: stat nothing, open, materialise a 4096-byte
// database with no tables, and report "no such table: orgs" — a fabricated
// symptom of a problem the tool had just caused. On a box whose bind mount
// silently failed to mount, which is exactly the volume_perms trap this
// feature exists to diagnose, that writes an empty database at the mount
// point and hides the real fault underneath it.
//
// The message names the path, which is fine: it is printed to the operator's
// own terminal and never collected. The bundle records only that collection
// was degraded.
func missingSQLiteFile(cfg app.Config) error {
	if cfg.Backend != "" && cfg.Backend != "sqlite" {
		return nil
	}
	// ":memory:" and any other DSN-shaped value (mode=memory, file: URIs) is
	// not a path to stat. Only a plain filename is checked.
	path := cfg.SQLitePath
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file:") || strings.Contains(path, "mode=memory") {
		return nil
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("database file does not exist: %s "+
			"(not created: a read-only diagnostic must not create the database it is inspecting — "+
			"check the path, and on a container check that the data volume actually mounted)", path)
	}
	return nil
}
