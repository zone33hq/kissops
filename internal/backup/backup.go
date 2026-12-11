// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package backup makes a consistent copy of the KissOPS database and reports
// it to backup monitoring like any customer backup.
//
// SQLite is copied in-process with VACUUM INTO on a read-only connection of
// its own: in WAL mode a reader never blocks the server's single writer
// connection, so a multi-second copy of a large file stalls nothing. Postgres
// is dumped by a pg_dump companion container (deploy/backup/pg-backup.sh),
// because the server image has no pg_dump; both report the same way.
package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Source is the backup source name reports carry. Declare a schedule for it
// (kissops.yaml `backups: - source: kissops-db`) to be paged when a backup is
// late or shrinks.
const Source = "kissops-db"

// Result describes one finished backup.
type Result struct {
	Path      string
	SizeBytes int64
	Duration  time.Duration
}

const prefix, suffix = "kissops-", ".db.gz"

// SQLite writes a gzipped, integrity-checked snapshot of the database at
// dbPath into dir as kissops-<UTC timestamp>.db.gz, then deletes all but the
// newest keep snapshots. Files in dir that are not snapshots are never
// touched.
func SQLite(ctx context.Context, dbPath, dir string, keep int, now time.Time) (Result, error) {
	start := time.Now()
	if keep < 1 {
		keep = 1
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Result{}, fmt.Errorf("backup dir: %w", err)
	}
	name := prefix + now.UTC().Format("20060102T150405Z") + suffix
	final := filepath.Join(dir, name)
	raw := filepath.Join(dir, "."+name+".tmp")
	defer os.Remove(raw)

	if err := vacuumInto(ctx, dbPath, raw); err != nil {
		return Result{}, err
	}
	if err := integrityCheck(ctx, raw); err != nil {
		return Result{}, err
	}
	size, err := gzipFile(raw, final+".tmp")
	if err != nil {
		os.Remove(final + ".tmp")
		return Result{}, err
	}
	// The rename is what makes a snapshot visible: a crash before it leaves
	// only dot-files, never a truncated .db.gz that looks restorable.
	if err := os.Rename(final+".tmp", final); err != nil {
		os.Remove(final + ".tmp")
		return Result{}, fmt.Errorf("backup rename: %w", err)
	}
	if err := prune(dir, keep); err != nil {
		return Result{}, err
	}
	return Result{Path: final, SizeBytes: size, Duration: time.Since(start)}, nil
}

func vacuumInto(ctx context.Context, dbPath, out string) error {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return fmt.Errorf("backup open: %w", err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, out); err != nil {
		return fmt.Errorf("backup VACUUM INTO: %w", err)
	}
	return nil
}

func integrityCheck(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return fmt.Errorf("backup check open: %w", err)
	}
	defer db.Close()
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&res); err != nil {
		return fmt.Errorf("backup integrity_check: %w", err)
	}
	if res != "ok" {
		return fmt.Errorf("backup integrity_check: %s", res)
	}
	return nil
}

func gzipFile(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if _, err := io.Copy(zw, in); err != nil {
		out.Close()
		return 0, fmt.Errorf("backup gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return 0, fmt.Errorf("backup gzip: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return 0, err
	}
	st, err := out.Stat()
	if err != nil {
		out.Close()
		return 0, err
	}
	return st.Size(), out.Close()
}

// prune deletes all but the newest keep snapshots. The timestamp in the name
// sorts chronologically, so the name order is the age order.
func prune(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var snaps []string
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, prefix) && strings.HasSuffix(n, suffix) {
			snaps = append(snaps, n)
		}
	}
	sort.Strings(snaps)
	for len(snaps) > keep {
		if err := os.Remove(filepath.Join(dir, snaps[0])); err != nil {
			return fmt.Errorf("backup prune: %w", err)
		}
		snaps = snaps[1:]
	}
	return nil
}

// Report sends a finished backup to POST <base>/v1/backup/report of the
// project the DSN names, exactly as a customer's backup script would.
func Report(ctx context.Context, client *http.Client, dsn string, r Result) error {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil || u.User.Username() == "" {
		return errors.New("backup report: the DSN carries no ingest token")
	}
	token := u.User.Username()
	u.User = nil
	u.Path = strings.TrimSuffix(u.Path[:strings.LastIndex(u.Path, "/")+1], "/") + "/v1/backup/report"
	body, _ := json.Marshal(map[string]any{
		"source":      Source,
		"size_bytes":  r.SizeBytes,
		"file":        filepath.Base(r.Path),
		"duration_ms": r.Duration.Milliseconds(),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("backup report: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("backup report: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("backup report: %s", resp.Status)
	}
	return nil
}
