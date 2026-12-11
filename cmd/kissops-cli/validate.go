// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zone33hq/kissops/internal/apply"
)

const validateUsage = `Usage: kissops-cli validate [-f kissops.yaml] [--env-file PATH]

Check kissops.yaml offline, without a server or an API key. A variable that
is not set is only a warning: kissops-cli apply needs it.
`

const envFileHelp = "dotenv file to read ${NAME} variables from, after the shell (default: .env next to kissops.yaml, when it exists)"

func (c *cli) validate(args []string) error {
	fl := c.newFlags("validate", validateUsage)
	file := fl.String("f", "kissops.yaml", "path to kissops.yaml")
	envFile := fl.String("env-file", "", envFileHelp)
	if err := parseNoArgs(fl, args); err != nil {
		return err
	}
	l, err := c.loadFile(*file, *envFile)
	if err != nil {
		return err
	}
	if len(l.missing) > 0 {
		fmt.Fprintf(c.stderr, "warning: %s\n", l.missingText())
	}
	if err := l.cfg.Validate(); err != nil {
		return invalid(*file, err)
	}
	monitors, backups := 0, 0
	if m := l.cfg.Monitors; m != nil {
		if m.Uptime != nil {
			monitors += len(*m.Uptime)
		}
		if m.Cron != nil {
			monitors += len(*m.Cron)
		}
		for _, list := range m.Kinds {
			monitors += len(list)
		}
	}
	if l.cfg.Backups != nil {
		backups = len(*l.cfg.Backups)
	}
	_, err = fmt.Fprintf(c.stdout, "%s is valid: %s, %s\n", *file, plural(monitors, "monitor"), plural(backups, "backup"))
	return err
}

// loaded is kissops.yaml, read and with its variables expanded.
type loaded struct {
	cfg     *apply.Config
	missing []string // the variables neither the shell nor envFile sets
	envFile string   // the env file read, or looked for
}

// loadFile reads kissops.yaml at path and expands its ${NAME} variables from
// the shell, then from envFile: by default the .env next to kissops.yaml,
// which need not exist, while a file named by --env-file must. The
// placeholders of missing variables stay in the config.
func (c *cli) loadFile(path, envFile string) (*loaded, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if envFile == "" {
		envFile = filepath.Join(filepath.Dir(path), ".env")
	} else if _, err := os.Stat(envFile); err != nil {
		return nil, fmt.Errorf("--env-file: %w", err)
	}
	dotenv, err := apply.DotenvLookup(envFile)
	if err != nil {
		return nil, err
	}
	// getenv cannot tell an empty variable from an unset one: an empty shell
	// variable leaves the name to the env file.
	shell := func(name string) (string, bool) {
		v := c.getenv(name)
		return v, v != ""
	}
	cfg, missing, err := apply.Load(raw, apply.ChainLookup(shell, dotenv), true)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &loaded{cfg: cfg, missing: missing, envFile: envFile}, nil
}

// missingText lists the missing variables and where they were looked up.
func (l *loaded) missingText() string {
	where := l.envFile
	if _, err := os.Stat(l.envFile); err != nil {
		where += ", which does not exist"
	}
	return fmt.Sprintf("missing variables: %s (looked up in the shell environment, then in %s)", strings.Join(l.missing, ", "), where)
}

// invalid reports Validate's errors, one per line.
func invalid(path string, err error) error {
	return fmt.Errorf("%s is invalid:\n  %s", path, strings.ReplaceAll(err.Error(), "\n", "\n  "))
}
