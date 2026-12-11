// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	// Bundle the IANA timezone database into the binary so rotations'
	// time.LoadLocation("Europe/Paris") works on distroless / minimal
	// container images that don't ship /usr/share/zoneinfo.
	_ "time/tzdata"

	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/selflog"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

const usage = `kissops — the KissOPS server

Usage:
  kissops [serve]
        Run the server: HTTP, ingest, UI and the background workers.
  kissops seed-demo
        Seed the self org with demo users and a 6-person rotation. Idempotent.
  kissops rename-user OLD_EMAIL NEW_EMAIL
        Rename a user. Sessions stay valid; future logins use the new email.
  kissops set-password EMAIL PASSWORD
        Reset a user's password (>= 8 chars). Sessions stay valid.
  kissops create-apikey [--org self] [--name cli]
        Mint an API key for kissops-cli / CI and print it to stdout, once.
  kissops rollup-pings
        Recompute the uptime rollup from raw ping events. SQLite: stop the
        server first, it holds the only connection.
  kissops backup [--out DIR] [--keep N]
        SQLite: write a gzipped, integrity-checked snapshot to DIR (default
        KISSOPS_BACKUP_DIR), keep the newest N (default KISSOPS_BACKUP_KEEP),
        and report it to KISSOPS_SELF_DSN. Safe while the server runs.
        Postgres: backups are the pg_dump companion's job; this says so.
  kissops support-bundle [--out PATH] [--check]
        Write a redacted diagnostic bundle, or with --check print the
        diagnosis and write nothing. Works on a box that cannot start.

Configuration comes from the environment (SQLITE_PATH, KISSOPS_BACKEND, ...).
`

// command is one parsed command line: the subcommand and its arguments.
type command struct {
	name string
	// rename-user, set-password
	arg1, arg2 string
	// create-apikey
	apiKeyOrg, apiKeyName string
	// support-bundle
	supportOut   string
	supportCheck bool
	// backup
	backupOut  string
	backupKeep int
}

// parseArgs turns the command line, without the program name, into a
// command. No arguments is serve, so the image's entrypoint runs the server.
func parseArgs(args []string) (command, error) {
	if len(args) == 0 {
		return command{name: "serve"}, nil
	}
	c := command{name: args[0]}
	fs := flag.NewFlagSet("kissops "+c.name, flag.ContinueOnError)
	// main prints the error and the usage once; the flag package would print both too.
	fs.SetOutput(io.Discard)
	var want int // positional arguments
	switch c.name {
	case "serve", "seed-demo", "rollup-pings":
	case "rename-user", "set-password":
		want = 2
	case "create-apikey":
		fs.StringVar(&c.apiKeyOrg, "org", "self", "org ID the new API key belongs to")
		fs.StringVar(&c.apiKeyName, "name", "cli", "human-readable name for the new API key")
	case "backup":
		fs.StringVar(&c.backupOut, "out", "", "directory for the snapshot (default KISSOPS_BACKUP_DIR)")
		fs.IntVar(&c.backupKeep, "keep", 0, "snapshots to keep (default KISSOPS_BACKUP_KEEP, else 7)")
	case "support-bundle":
		fs.StringVar(&c.supportOut, "out", "", "path for the bundle (default: ./kissops-support-<ts>.tar.gz)")
		fs.BoolVar(&c.supportCheck, "check", false, "diagnose this install and print the result, writing nothing")
	case "-h", "-help", "--help", "help":
		return command{name: "help"}, nil
	default:
		return command{}, fmt.Errorf("unknown command %q", c.name)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return command{}, err
	}
	if fs.NArg() != want {
		return command{}, fmt.Errorf("%s: want %d arguments, got %d", c.name, want, fs.NArg())
	}
	if want == 2 {
		c.arg1, c.arg2 = fs.Arg(0), fs.Arg(1)
	}
	return c, nil
}

func main() {
	cmd, err := parseArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) || cmd.name == "help" {
		fmt.Print(usage)
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "kissops: %v\n\n%s", err, usage)
		os.Exit(2)
	}
	supportBundle := cmd.name == "support-bundle"

	// One logger for the whole process: selflog's handler writes stderr
	// (text, or JSON with KISSOPS_LOG_FORMAT=json), counts call sites for the support bundle, and
	// hands warnings and errors to the instance error log once StartWorkers
	// installs its writer. Lshortfile must be set before SetDefault: slog's
	// bridge for the log package captures call sites only when it is.
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	logJSON, logWarn := app.LogFormatFromEnv()
	slog.SetDefault(slog.New(selflog.NewHandler(os.Stderr, logJSON)))
	if logWarn != "" {
		slog.Warn(logWarn)
	}

	cfg, err := app.LoadConfig()
	if err != nil {
		// A config error is one of the ways a box fails to start, which makes
		// it exactly the case someone needs a bundle for — refusing to run
		// support-bundle here would mean the box with the worst config is
		// the one box that cannot produce a diagnosis of itself. LoadConfig
		// returns cfg partially populated even on error, which is enough for
		// a degraded bundle.
		//
		// err is threaded into runSupportBundle rather than only logged
		// here. app.Build will fail again downstream — on a database that is
		// fine — and without the config error the check reported that
		// downstream symptom as the diagnosis: "check org: no such table:
		// orgs" for an install whose actual problem is a short
		// COOKIE_SECRET. The operator then goes and looks at the database.
		if supportBundle {
			log.Printf("config: %v — collecting a degraded bundle", err)
			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			os.Exit(runSupportBundle(ctx, cfg, cmd.supportOut, cmd.supportCheck, err))
		}
		log.Fatalf("config: %v", err)
	}

	if cmd.name == "backup" {
		os.Exit(runBackup(cfg, cmd))
	}

	// Printed before anything else can fail. "Which build is this?" is the
	// first question of every support conversation, and the answer has to
	// survive a boot that does not complete.
	log.Printf("KissOPS %s", app.BuildInfo())

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if supportBundle {
		// nil: LoadConfig succeeded on this path, so any failure below is
		// genuinely app.Build's and not a config error in disguise.
		os.Exit(runSupportBundle(ctx, cfg, cmd.supportOut, cmd.supportCheck, nil))
	}

	c, err := app.Build(ctx, cfg)
	if err != nil {
		log.Fatalf("build: %v", err)
	}
	defer c.Close()

	// The admin commands below operate on a known org, so they bind the storage
	// tenant scope to it. Without this they run unscoped, and on Postgres
	// row-level security refuses them — correctly: an unscoped session may not
	// read or write tenant rows. The user-keyed commands are the exception:
	// users are global and resolved by email, before any org is chosen.
	switch cmd.name {
	case "seed-demo":
		seedCfg := app.SeedDemoOrgConfig{}
		orgID := seedCfg.OrgID
		if orgID == "" {
			orgID = app.DefaultSeedOrgID
		}
		if err := app.SeedDemoOrg(tenant.With(ctx, orgID), c.Meta, seedCfg); err != nil {
			log.Fatalf("seed-demo: %v", err)
		}
		log.Println("seed-demo: done")
		return

	case "rollup-pings":
		// Unscoped by design — instance-wide: enumerating the tenants is what
		// decides which tenants there are to recompute, so it cannot itself
		// belong to one. Each org's recompute below is scoped to that org.
		orgIDs, err := c.Meta.ListOrgIDs(tenant.AsSystem(ctx))
		if err != nil {
			log.Fatalf("rollup-pings: list orgs: %v", err)
		}
		// Per org, scoped: the recompute statement groups by org_id, so under
		// Postgres row-level security an unscoped run would match no rows at
		// all and silently do nothing.
		now := time.Now().UTC()
		for _, orgID := range orgIDs {
			orgCtx := tenant.With(ctx, orgID)
			if err := c.Events.RollupPingsBetween(orgCtx, time.Time{}, now.AddDate(0, 0, 1)); err != nil {
				log.Fatalf("rollup-pings: org %s: %v", orgID, err)
			}
			// Report what the org actually ended up with. A backfill that
			// silently matched no rows — the shape a tenant-scoping mistake
			// takes under row-level security — is otherwise indistinguishable
			// from one that worked, and the operator running this has no
			// other way to look inside a distroless container.
			windows, err := c.Events.UptimeWindowsForOrg(orgCtx, orgID, now.AddDate(0, 0, -399), now)
			if err != nil {
				log.Fatalf("rollup-pings: org %s: read back: %v", orgID, err)
			}
			var samples int64
			for _, w := range windows {
				samples += w.Samples()
			}
			log.Printf("rollup-pings: org %s: %d monitors, %d samples in the rollup", orgID, len(windows), samples)
		}
		log.Printf("rollup-pings: %d orgs", len(orgIDs))
		return

	case "rename-user":
		if err := app.RenameUserEmail(ctx, c.Meta, cmd.arg1, cmd.arg2); err != nil {
			log.Fatalf("rename-user: %v", err)
		}
		return

	case "set-password":
		if err := app.SetUserPassword(ctx, c.Meta, cmd.arg1, cmd.arg2); err != nil {
			log.Fatalf("set-password: %v", err)
		}
		log.Println("set-password: done")
		return

	case "create-apikey":
		token, err := app.CreateAPIKey(
			tenant.With(ctx, domain.OrgID(cmd.apiKeyOrg)), c.Meta, cmd.apiKeyOrg, cmd.apiKeyName)
		if err != nil {
			log.Fatalf("create-apikey: %v", err)
		}
		// Print the token to stdout (not the log) so it can be captured cleanly.
		fmt.Println(token)
		log.Printf("create-apikey: minted %q for org %q (token printed to stdout, shown once)", cmd.apiKeyName, cmd.apiKeyOrg)
		return
	}

	srv, err := app.NewHTTPServer(ctx, c)
	if err != nil {
		log.Fatalf("http server: %v", err)
	}

	app.StartWorkers(ctx, c)

	go func() {
		log.Printf("listening on %s (mode=%s)", srv.Addr, cfg.DeployMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server: listen failed", "err", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down")
	shCtx, shCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shCancel()
	if err := srv.Shutdown(shCtx); err != nil {
		slog.Error("server: shutdown failed", "err", err)
		os.Exit(1)
	}
}
