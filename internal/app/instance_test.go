// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/support"
)

func TestInstanceHealthDecodesChecksJSON(t *testing.T) {
	want := support.Report{Findings: []support.Finding{{Rule: "prune_stall", Status: support.StatusFail}}}
	body, _ := json.Marshal(want)
	build := func(context.Context) (map[string][]byte, support.Manifest, error) {
		return map[string][]byte{"checks.json": body}, support.Manifest{}, nil
	}
	got, err := instanceHealth(build, time.Second)(context.Background())
	if err != nil {
		t.Fatalf("instanceHealth: %v", err)
	}
	if len(got.Findings) != 1 || got.Findings[0].Rule != "prune_stall" || got.Findings[0].Status != support.StatusFail {
		t.Fatalf("findings = %+v, want the one prune_stall fail", got.Findings)
	}
}

func TestInstanceHealthMissingChecksIsAnError(t *testing.T) {
	build := func(context.Context) (map[string][]byte, support.Manifest, error) {
		return map[string][]byte{}, support.Manifest{}, nil
	}
	if _, err := instanceHealth(build, time.Second)(context.Background()); err == nil {
		t.Fatal("no checks.json must be an error, not an empty healthy report")
	}
}

// Review focus 3: a collector stuck on the single SQLite connection must not
// hold the page. The fake ignores ctx on purpose.
func TestInstanceHealthTimesOutEvenIfCollectionIgnoresContext(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	build := func(context.Context) (map[string][]byte, support.Manifest, error) {
		<-release
		return nil, support.Manifest{}, nil
	}
	start := time.Now()
	_, err := instanceHealth(build, 50*time.Millisecond)(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("returned after %v; the timeout did not bound the call", elapsed)
	}
}
