// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/support"
)

func supportGenerator() support.Generator {
	return support.Generator{Version: "1.4.0", Commit: "a1b2c3d", BuildTime: "2026-09-12T10:00:00Z"}
}

func testDeps() Deps {
	return Deps{
		Build:      supportGenerator(),
		DeployMode: "self_hosted",
		Dialect:    "sqlite",
		InstallID:  "install-abc",
		Environ:    []string{"DEPLOY_MODE=self_hosted", "SMTP_PASS=hunter2"},
		Now:        func() time.Time { return time.Date(2026, 9, 12, 14, 30, 0, 0, time.UTC) },
	}
}

func TestGatherProducesTheProcessFiles(t *testing.T) {
	files, failures := Gather(context.Background(), testDeps())
	for _, want := range []string{"version.json", "config.json", "runtime.json", "goroutines.txt", "logs.json"} {
		if _, ok := files[want]; !ok {
			t.Fatalf("missing %s; got %v (failures: %+v)", want, keys(files), failures)
		}
	}
}

func TestGatherNeverEmitsASecretValue(t *testing.T) {
	files, _ := Gather(context.Background(), testDeps())
	for name, body := range files {
		if strings.Contains(string(body), "hunter2") {
			t.Fatalf("%s leaked a secret value", name)
		}
	}
}

func TestOneFailingCollectorDoesNotStopTheBundle(t *testing.T) {
	boom := Collector{Name: "boom.json", Fn: func(context.Context, Deps) ([]byte, error) {
		return nil, errors.New("prune org acme-corp failed")
	}}
	files, failures := gatherWith(context.Background(), testDeps(),
		append([]Collector{boom}, processCollectors()...))

	if _, ok := files["version.json"]; !ok {
		t.Fatal("a failing collector suppressed the rest of the bundle")
	}
	if len(failures) != 1 || failures[0].Collector != "boom.json" {
		t.Fatalf("failures = %+v, want one for boom.json", failures)
	}
	if strings.Contains(failures[0].ErrType, "acme-corp") {
		t.Fatalf("failure record kept the error message: %q", failures[0].ErrType)
	}
	body, ok := files["errors.json"]
	if !ok {
		t.Fatal("failures must appear in the bundle as errors.json")
	}
	var got []Failure
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("errors.json is not the Failure list: %v", err)
	}
}

func TestBuildStampsSourceAndDegraded(t *testing.T) {
	files, m, _ := Build(context.Background(), testDeps(), "server", false)

	if m.Source != "server" {
		t.Fatalf("Source = %q, want server", m.Source)
	}
	if m.Degraded {
		t.Fatal("Degraded should be false when the caller says so")
	}
	if m.SchemaVersion != support.SchemaVersion {
		t.Fatalf("SchemaVersion = %d", m.SchemaVersion)
	}
	if m.Fingerprint == "" {
		t.Fatal("Fingerprint must be set")
	}
	if _, ok := files["checks.json"]; !ok {
		t.Fatal("Build must embed checks.json")
	}
}

func TestBuildStampsGeneratedAtAfterCollection(t *testing.T) {
	// clock_skew fires on a heartbeat dated after GeneratedAt. That is only
	// sound because collection happens first, so a beat is necessarily at or
	// before the stamp. Stamping the manifest at entry would invert the rule
	// into firing on every healthy bundle — so this test has to be able to
	// tell "stamped after Gather" from "stamped before it".
	base := time.Date(2026, 9, 13, 12, 0, 0, 0, time.UTC)
	var calls []time.Time

	d := testDeps()
	d.Now = func() time.Time {
		t := base.Add(time.Duration(len(calls)) * time.Second)
		calls = append(calls, t)
		return t
	}

	_, m, _ := Build(context.Background(), d, "cli", false)

	if len(calls) < 2 {
		t.Fatalf("expected the collectors to read the clock before the manifest is stamped, got %d reads", len(calls))
	}
	if got, want := m.GeneratedAt, calls[len(calls)-1]; !got.Equal(want) {
		t.Fatalf("GeneratedAt = %v, want the last clock read %v — the manifest must be stamped after collection", got, want)
	}
	if m.GeneratedAt.Equal(calls[0]) {
		t.Fatal("GeneratedAt is the first clock read, so the manifest was stamped before the collectors ran")
	}
}

// TestWithChecksEmbedsTheDiagnosis moved from cmd/kissops's
// TestBundleContainsItsOwnDiagnosis when withChecks moved into this package.
func TestWithChecksEmbedsTheDiagnosis(t *testing.T) {
	files := map[string][]byte{"migrations.json": []byte(`{"embedded":[1,2],"applied":[1],"missing":[2]}`)}
	m := support.Manifest{SchemaVersion: support.SchemaVersion, GeneratedAt: time.Date(2026, 9, 12, 14, 30, 0, 0, time.UTC)}
	out := withChecks(files, m)
	if _, ok := out["checks.json"]; !ok {
		t.Fatal("checks.json missing — the diagnosis must travel with the bundle")
	}
	if !bytes.Contains(out["checks.json"], []byte("migration_gap")) {
		t.Fatalf("checks.json did not run the rules: %s", out["checks.json"])
	}
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
