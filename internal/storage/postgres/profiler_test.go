// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres_test

import (
	"context"
	"regexp"
	"testing"

	"github.com/zone33hq/kissops/internal/storage/postgres"
)

// The profiler reports every top-level table once, day partitions folded
// into their parent, with sizes and an engine-wide total.
func TestStorageProfilerFoldsPartitions(t *testing.T) {
	stores, _ := newStores(t)
	prof, err := postgres.NewStorageProfiler(stores.DB).ProfileStorage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if prof.Engine != "postgres" || prof.TotalBytes <= 0 {
		t.Fatalf("profile = engine %q total %d", prof.Engine, prof.TotalBytes)
	}
	seen := map[string]bool{}
	for _, tp := range prof.Tables {
		if seen[tp.Table] {
			t.Errorf("table %q listed twice", tp.Table)
		}
		seen[tp.Table] = true
		if tp.DataBytes < 0 || tp.IndexBytes < 0 {
			t.Errorf("%s: negative size", tp.Table)
		}
	}
	for _, want := range []string{"logs", "error_events", "projects"} {
		if !seen[want] {
			t.Errorf("missing %q", want)
		}
	}
	partition := regexp.MustCompile(`_(\d{8}|default)$|^logs_(app|access|audit|other)$`)
	for name := range seen {
		if partition.MatchString(name) {
			t.Errorf("partition %q listed on its own", name)
		}
	}
	for _, tp := range prof.Tables {
		if tp.Table == "logs" && tp.IndexBytes == 0 {
			t.Error("logs: index bytes 0 — the partitions' indexes were not folded in")
		}
	}
}
