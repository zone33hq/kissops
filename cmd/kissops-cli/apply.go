// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/apply"
)

// The output modes of kissops-cli apply.
const (
	outputDotenv = "dotenv"
	outputJSON   = "json"
	outputGitHub = "github"
)

const applyUsage = `Usage: kissops-cli apply [flags]

Make the KissOPS server match kissops.yaml: print the plan, ask before
changing anything when run in a terminal, apply, then hand on the
application's environment: KISSOPS_DSN, and KISSOPS_ALERT_ROUTING_KEY_<NAME>
for each routing key alerts.routing_keys declares.

A section kissops.yaml declares is managed: what it does not name is reported,
and deleted with --prune ([] declares an empty list). A section left out, or
written without a value, is not touched. --prune covers monitors, backups and
routing keys; the channels alerts.notify created and no longer lists are
deleted on every apply, as they belong to notify.

Output: dotenv prints KEY=VALUE lines on stdout, unless --out is given. json
prints the result, env and changes included. github masks every secret,
appends the environment to $GITHUB_ENV, and the plan to $GITHUB_STEP_SUMMARY
when that is set. --out upserts the environment into a dotenv file in every
mode.

Exit codes: 0 success, 1 error, 2 changes pending (--dry-run --detailed-exitcode).
`

func (c *cli) apply(args []string) error {
	fl := c.newFlags("apply", applyUsage)
	file := fl.String("f", "kissops.yaml", "path to kissops.yaml")
	dryRun := fl.Bool("dry-run", false, "print the plan and change nothing")
	prune := fl.Bool("prune", false, "delete the monitors, backups and routing keys a declared section does not name")
	yes := fl.Bool("yes", false, "apply without asking")
	detailed := fl.Bool("detailed-exitcode", false, "with --dry-run, exit 2 when changes are pending")
	rotate := fl.Bool("rotate", false, "replace the ingest token: KISSOPS_DSN changes, and the old one stops working at once")
	ingestURL := fl.String("ingest-url", "", "base URL applications send to (default: $KISSOPS_INGEST_URL, else the host)")
	publicIngestURL := fl.String("public-ingest-url", "", "base URL browsers send to; defaults to --host. Set it when --ingest-url is a private address")
	envFile := fl.String("env-file", "", envFileHelp)
	out := fl.String("out", "", "also upsert the environment into this dotenv file, keeping its other lines (mode 0600)")
	output := fl.String("output", "", "dotenv, json or github (default: github when GITHUB_ACTIONS=true, else dotenv)")
	host := fl.String("host", "", "KissOPS base URL (default: $KISSOPS_HOST, else the saved host)")
	token := fl.String("token", "", "API key (default: $KISSOPS_TOKEN, else the saved key)")
	if err := parseNoArgs(fl, args); err != nil {
		return err
	}
	if *detailed && !*dryRun {
		return errors.New("--detailed-exitcode needs --dry-run")
	}
	mode, err := c.outputMode(*output)
	if err != nil {
		return err
	}

	l, err := c.loadFile(*file, *envFile)
	if err != nil {
		return err
	}
	var problems []error
	if len(l.missing) > 0 {
		problems = append(problems, errors.New(l.missingText()))
	}
	if err := l.cfg.Validate(); err != nil {
		problems = append(problems, invalid(*file, err))
	}
	if err := errors.Join(problems...); err != nil {
		return err
	}

	h, t := c.resolve(*host, *token)
	if h == "" || t == "" {
		return errors.New("no server to apply to: pass --host and --token, set KISSOPS_HOST and KISSOPS_TOKEN, or run kissops-cli login")
	}
	opt := apply.Options{
		Prune:  *prune,
		DryRun: *dryRun,
		Rotate: *rotate,
		// The application's ingest URL may be private; the browser's must not
		// be, so it defaults to the host the CLI was pointed at, not to it.
		IngestURL:       resolveIngestURL(*ingestURL, c.getenv, h),
		PublicIngestURL: cmp.Or(*publicIngestURL, h),
		Log:             c.stderr,
	}
	if c.interactive && !*yes && !*dryRun && mode != outputGitHub {
		opt.Confirm = c.confirm
	}
	res, err := apply.Run(context.Background(), apiclient.New(h, t), l.cfg, opt)
	if errors.Is(err, apply.ErrAborted) {
		return errors.New("aborted: nothing was changed")
	}
	if res == nil {
		return err
	}
	// A run that failed after giving the project a new ingest token still
	// returns its environment: hand it on, or the KISSOPS_DSN that now works
	// is lost, and then fail.
	writeErr := c.writeEnv(res, mode, *out)
	if err = errors.Join(err, writeErr); err != nil {
		return err
	}
	if *dryRun {
		if *detailed && res.Pending {
			return exitStatus(2)
		}
		return nil
	}
	if c.interactive && mode != outputGitHub {
		c.applyNextSteps(l.cfg)
	}
	return nil
}

// outputMode is --output, else github under GitHub Actions, else dotenv. The
// github mode needs the GITHUB_ENV file to append the environment to.
func (c *cli) outputMode(flagValue string) (string, error) {
	mode := flagValue
	if mode == "" {
		mode = outputDotenv
		if c.getenv("GITHUB_ACTIONS") == "true" {
			mode = outputGitHub
		}
	}
	switch mode {
	case outputDotenv, outputJSON:
		return mode, nil
	case outputGitHub:
		if c.getenv("GITHUB_ENV") == "" {
			return "", errors.New("the github output needs GITHUB_ENV, which GitHub Actions sets; elsewhere use --output dotenv")
		}
		return mode, nil
	}
	return "", fmt.Errorf("--output %q: want dotenv, json or github", mode)
}

// resolveIngestURL is where applications send to: --ingest-url, else
// KISSOPS_INGEST_URL, else the API host.
func resolveIngestURL(flagValue string, getenv func(string) string, host string) string {
	return cmp.Or(flagValue, getenv("KISSOPS_INGEST_URL"), host)
}

// writeEnv hands res's environment on as mode says, and upserts it into the
// dotenv file out unless out is "". A dry run of a project, or of an ingest
// token, still to be created has no environment: none is written then, but
// the json mode still prints the result and the github mode still writes the
// plan to the job summary.
func (c *cli) writeEnv(res *apply.Result, mode, out string) error {
	if mode == outputJSON {
		if err := apply.WriteJSON(c.stdout, res); err != nil {
			return err
		}
	}
	if len(res.Env) == 0 {
		fmt.Fprintln(c.stderr, "No KISSOPS_DSN yet: the project or its ingest token is still to be created, so no environment was written.")
		if mode == outputGitHub {
			// No mask and no GITHUB_ENV line: a project's first pull request
			// plans it before it exists, and that plan belongs in the summary.
			return apply.WriteGitHubSummary(c.getenv("GITHUB_STEP_SUMMARY"), res)
		}
		return nil
	}
	var errs []error
	switch {
	case mode == outputGitHub:
		errs = append(errs, apply.WriteGitHub(c.stdout, c.getenv("GITHUB_ENV"), c.getenv("GITHUB_STEP_SUMMARY"), res))
	case mode == outputDotenv && out == "":
		errs = append(errs, apply.WriteDotenv(c.stdout, res.Env))
	}
	if out != "" {
		if err := apply.UpsertDotenv(out, res.Env); err != nil {
			errs = append(errs, fmt.Errorf("--out %s: %w", out, err))
		} else {
			fmt.Fprintf(c.stderr, "wrote %s to %s\n", plural(len(res.Env), "key"), out)
		}
	}
	return errors.Join(errs...)
}

// applyNextSteps tells the person at the terminal what to do with the
// environment after a real apply.
func (c *cli) applyNextSteps(cfg *apply.Config) {
	var b strings.Builder
	b.WriteString("\nNext steps:\n")
	b.WriteString("  - Set KISSOPS_DSN in your application's environment. It stays the same on every apply; only --rotate changes it.\n")
	b.WriteString("  - KISSOPS_DSN is a server-side secret: never ship it in a browser or mobile bundle — it can send pings and open alerts that page on-call.\n")
	if cfg.Browser != nil {
		b.WriteString("  - KISSOPS_PUBLIC_DSN is safe in a browser bundle (VITE_KISSOPS_PUBLIC_DSN, NEXT_PUBLIC_KISSOPS_PUBLIC_DSN): it can only send error events.\n")
		b.WriteString("    It points at the public host (--host), not --ingest-url, since visitors' browsers have to reach it; override with --public-ingest-url.\n")
	}
	if cfg.Monitors != nil && cfg.Monitors.Cron != nil && len(*cfg.Monitors.Cron) > 0 {
		b.WriteString("  - Make each cron job ping KissOPS when it succeeds:\n")
		for _, m := range *cfg.Monitors.Cron {
			// Escaped for the URL path, and for the shell's double quotes.
			name := strings.ReplaceAll(url.PathEscape(m.Name), "$", "%24")
			b.WriteString(`      curl -fsS "${KISSOPS_DSN%/*}/v1/ping/` + name + "\"\n")
		}
	}
	fmt.Fprint(c.stderr, b.String())
}
