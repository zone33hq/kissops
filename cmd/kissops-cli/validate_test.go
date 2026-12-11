// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apply"
)

func TestValidate_MissingVarsAreWarnings(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", `project: shop
monitors:
  uptime:
    - name: website
      url: ${APP_URL}
  cron:
    - name: nightly-job
      every: ${NIGHTLY_EVERY}
      grace: 30m
backups:
  - source: postgres-nightly
    every: 24h
`)
	// No server and no API key: validate is offline.
	env := map[string]string{"HOME": t.TempDir()}

	out := runCLI(env, "", "validate", "-f", file)
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if want := file + " is valid: 2 monitors, 1 backup\n"; out.stdout != want {
		t.Errorf("stdout = %q, want %q", out.stdout, want)
	}
	if !strings.Contains(out.stderr, "warning") || !strings.Contains(out.stderr, "APP_URL, NIGHTLY_EVERY") {
		t.Errorf("stderr lacks a warning listing APP_URL, NIGHTLY_EVERY:\n%s", out.stderr)
	}

	writeFile(t, dir, ".env", "APP_URL=https://shop.example.com\nNIGHTLY_EVERY=24h\n")
	if out := runCLI(env, "", "validate", "-f", file); out.code != 0 || out.stderr != "" {
		t.Errorf("with every variable set: exit %d, stderr %q", out.code, out.stderr)
	}

	writeFile(t, dir, ".env", "APP_URL=ftp://shop.example.com\nNIGHTLY_EVERY=24h\n")
	if out := runCLI(env, "", "validate", "-f", file); out.code != 1 || !strings.Contains(out.stderr, "url must start with http:// or https://") {
		t.Errorf("invalid file: exit %d, want 1 with the error\nstderr:\n%s", out.code, out.stderr)
	}
	if out := runCLI(env, "", "validate", "-f", filepath.Join(dir, "nope.yaml")); out.code != 1 {
		t.Errorf("missing file: exit %d, want 1", out.code)
	}
}

// TestValidate_CountsGenericKindMonitors: the "N monitors" count includes
// monitors.<kind> lists (tcp, dns, …), not just uptime and cron.
func TestValidate_CountsGenericKindMonitors(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "kissops.yaml", `project: shop
monitors:
  uptime:
    - name: website
      url: https://shop.example.com
  tcp:
    - name: db
      host: db.internal:5432
  dns:
    - name: apex
      record: example.org
    - name: mail
      record: example.org
      type: MX
`)
	env := map[string]string{"HOME": t.TempDir()}
	out := runCLI(env, "", "validate", "-f", file)
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if want := file + " is valid: 4 monitors, 0 backups\n"; out.stdout != want {
		t.Errorf("stdout = %q, want %q", out.stdout, want)
	}
}

func TestInit_WritesValidFileAndRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "My Shop_App")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	env := map[string]string{"HOME": t.TempDir()}

	out := runCLI(env, "", "init")
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	file := filepath.Join(dir, "kissops.yaml")
	raw := readFile(t, file)
	if !strings.HasPrefix(raw, "# yaml-language-server: $schema=https://YOUR-KISSOPS-HOST/schema/kissops.json\n") {
		t.Errorf("schema header = %q", strings.SplitN(raw, "\n", 2)[0])
	}
	cfg, missing, err := apply.Load([]byte(raw), nil, false)
	if err != nil || len(missing) > 0 {
		t.Fatalf("Load: %v (missing %v)", err, missing)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if cfg.Project != "my-shop-app" {
		t.Errorf("project = %q, want my-shop-app (from the directory name)", cfg.Project)
	}
	for _, want := range []string{"kissops-cli validate", "kissops-cli apply --dry-run", "YOUR-KISSOPS-HOST"} {
		if !strings.Contains(out.stderr, want) {
			t.Errorf("next steps lack %q:\n%s", want, out.stderr)
		}
	}

	writeFile(t, dir, "kissops.yaml", "project: edited\n")
	out = runCLI(env, "", "init", "--project", "other")
	if out.code != 1 || !strings.Contains(out.stderr, "already exists") {
		t.Errorf("second init: exit %d, want 1 saying the file exists\nstderr:\n%s", out.code, out.stderr)
	}
	if got := readFile(t, file); got != "project: edited\n" {
		t.Errorf("second init changed the file to %q", got)
	}

	env["KISSOPS_HOST"] = "https://kissops.example.com/"
	second := filepath.Join(t.TempDir(), "kissops.yaml")
	if out := runCLI(env, "", "init", "-f", second, "--project", "billing-api"); out.code != 0 {
		t.Fatalf("init -f --project: exit %d\nstderr:\n%s", out.code, out.stderr)
	}
	raw = readFile(t, second)
	if !strings.HasPrefix(raw, "# yaml-language-server: $schema=https://kissops.example.com/schema/kissops.json\n") || !strings.Contains(raw, "\nproject: billing-api\n") {
		t.Errorf("init with a host and --project wrote:\n%s", raw)
	}

	third := filepath.Join(t.TempDir(), "kissops.yaml")
	if out := runCLI(env, "", "init", "-f", third, "--project", "Bad Slug"); out.code != 1 {
		t.Errorf("invalid --project: exit %d, want 1", out.code)
	}
	if _, err := os.Stat(third); !os.IsNotExist(err) {
		t.Errorf("an invalid --project wrote a file (%v)", err)
	}
}

func TestSchema_PrintsJSON(t *testing.T) {
	out := runCLI(nil, "", "schema")
	if out.code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", out.code, out.stderr)
	}
	if out.stdout != string(apply.SchemaJSON) {
		t.Errorf("stdout is not apply.SchemaJSON")
	}
	if !json.Valid([]byte(out.stdout)) {
		t.Errorf("stdout is not valid JSON")
	}
}
