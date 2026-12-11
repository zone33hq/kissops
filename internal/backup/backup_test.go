// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package backup

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func seedDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kissops.db")
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE things (id INTEGER PRIMARY KEY, v TEXT)`,
		`INSERT INTO things(v) VALUES ('a'), ('b'), ('c')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// The snapshot must open as a database with every row, gzipped on disk.
func TestSQLiteSnapshotRestores(t *testing.T) {
	src := seedDB(t)
	dir := t.TempDir()
	now := time.Date(2026, 10, 8, 3, 0, 0, 0, time.UTC)

	res, err := SQLite(context.Background(), src, dir, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(res.Path) != "kissops-20261008T030000Z.db.gz" || res.SizeBytes <= 0 {
		t.Fatalf("result = %+v", res)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("dir holds %d files, want only the .gz (no temp left behind)", len(entries))
	}

	// Restore: gunzip, open, count.
	f, err := os.Open(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored.db")
	out, _ := os.Create(restored)
	if _, err := io.Copy(out, zr); err != nil {
		t.Fatal(err)
	}
	out.Close()
	db, err := sql.Open("sqlite", restored)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM things`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("restored rows = %d, %v; want 3", n, err)
	}
}

func TestSQLiteKeepsOnlyTheNewest(t *testing.T) {
	src := seedDB(t)
	dir := t.TempDir()
	// An unrelated file in the directory is never touched.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	for i := range 5 {
		if _, err := SQLite(context.Background(), src, dir, 3, start.AddDate(0, 0, i)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := "kissops-20261003T030000Z.db.gz kissops-20261004T030000Z.db.gz kissops-20261005T030000Z.db.gz notes.txt"
	if strings.Join(got, " ") != want {
		t.Fatalf("dir = %v, want %s", got, want)
	}
}

func TestReportPostsToTheDSN(t *testing.T) {
	var gotAuth, gotPath string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	dsn := strings.Replace(srv.URL, "http://", "http://tok123@", 1) + "/prefix/42"

	err := Report(context.Background(), srv.Client(), dsn, Result{Path: "/b/kissops-x.db.gz", SizeBytes: 1234, Duration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok123" || gotPath != "/prefix/v1/backup/report" {
		t.Fatalf("auth %q path %q", gotAuth, gotPath)
	}
	if body["source"] != Source || body["size_bytes"].(float64) != 1234 || body["file"] != "kissops-x.db.gz" {
		t.Fatalf("body = %v", body)
	}
}

func TestReportRejectsADSNWithoutAToken(t *testing.T) {
	if err := Report(context.Background(), http.DefaultClient, "http://host:8080/3", Result{}); err == nil {
		t.Fatal("want an error for a DSN with no token")
	}
}
