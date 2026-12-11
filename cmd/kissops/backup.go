// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/zone33hq/kissops/internal/app"
)

// runBackup is `kissops backup`. It needs no app.Build: the snapshot reads the
// database file on a connection of its own, so it runs beside a live server.
func runBackup(cfg app.Config, cmd command) int {
	dir, keep := cmd.backupOut, cmd.backupKeep
	if dir == "" {
		dir = cfg.BackupDir
	}
	if keep <= 0 {
		keep = cfg.BackupKeep
	}
	if dir == "" && cfg.Backend != "postgres" {
		fmt.Fprintln(os.Stderr, "kissops backup: no directory: pass --out DIR or set KISSOPS_BACKUP_DIR")
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	res, err := app.BackupOnce(ctx, cfg, dir, keep)
	if errors.Is(err, app.ErrBackupPostgres) {
		fmt.Fprintf(os.Stderr, "kissops backup: %v\n", err)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "kissops backup: %v\n", err)
		return 1
	}
	fmt.Printf("%s\t%d bytes\t%dms\n", res.Path, res.SizeBytes, res.Duration.Milliseconds())
	return 0
}
