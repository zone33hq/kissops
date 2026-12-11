// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/backup"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// ErrBackupPostgres: the server image has no pg_dump, so a Postgres backup is
// the pg_dump companion's job (deploy/backup/pg-backup.sh).
var ErrBackupPostgres = errors.New("backup: on Postgres, backups are taken by the pg_dump companion container (the `backup` service in docker-compose.pg.yml), not by the server")

// BackupOnce snapshots the SQLite database into dir, keeping keep snapshots,
// and reports it to KISSOPS_SELF_DSN when that is set. A failed report does
// not fail the backup: the file is on disk either way, and a backup that
// never arrives is what BackupLate pages about.
func BackupOnce(ctx context.Context, cfg Config, dir string, keep int) (backup.Result, error) {
	if cfg.Backend == "postgres" {
		return backup.Result{}, ErrBackupPostgres
	}
	res, err := backup.SQLite(ctx, cfg.SQLitePath, dir, keep, time.Now())
	if err != nil {
		return res, err
	}
	if cfg.SelfDSN != "" {
		client := &http.Client{Timeout: 30 * time.Second, Transport: cfg.OutboundPolicy().FixedTransport()}
		if err := backup.Report(ctx, client, cfg.SelfDSN, res); err != nil {
			slog.Error("backup: report failed", "err", err)
		}
	}
	return res, nil
}

// backupFirstRun is how long after boot the first daily backup runs: late
// enough not to compete with the boot backfills, early enough that a server
// restarted every day still backs up every day.
const backupFirstRun = 10 * time.Minute

// RunBackups takes a SQLite snapshot shortly after boot and then every 24h.
func RunBackups(ctx context.Context, cfg Config) {
	const period = 24 * time.Hour
	first := time.NewTimer(backupFirstRun)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		start := time.Now()
		res, err := BackupOnce(ctx, cfg, cfg.BackupDir, cfg.BackupKeep)
		if err != nil && ctx.Err() == nil {
			slog.Error("backup: failed", "err", err)
		} else if err == nil {
			slog.Info("backup: done", "file", res.Path, "bytes", res.SizeBytes, "ms", res.Duration.Milliseconds())
		}
		selfstat.Beat("backup", err, map[string]int64{
			"size_bytes":  res.SizeBytes,
			"duration_ms": time.Since(start).Milliseconds(),
			"period_ms":   period.Milliseconds(),
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
