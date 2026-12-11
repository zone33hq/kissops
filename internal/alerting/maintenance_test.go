// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

func stalledBeats() []selfstat.BeatRecord {
	day := int64(24 * time.Hour / time.Millisecond)
	return []selfstat.BeatRecord{
		{Name: "pruner", At: time.Date(2026, 10, 7, 11, 0, 0, 0, time.UTC), ErrType: "*errors.errorString",
			Fields: map[string]int64{"period_ms": day, "compact_failed": 1}},
	}
}

func TestMaintenanceStalledPagesSelfHosted(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	d := &TriggerDeps{Maintenance: &MaintenanceWatch{Beats: stalledBeats, Started: now.Add(-time.Hour)}}
	got := MaintenanceStalled(context.Background(), d, "self", now)
	if len(got) != 2 {
		t.Fatalf("firings = %+v, want compact and pruner", got)
	}
	for i, key := range []string{"maintenance:compact", "maintenance:pruner"} {
		f := got[i]
		if f.DedupKey != key || f.TriggerKind != "maintenance_stalled" || f.ProjectID != "" || f.Title == "" || f.Summary == "" {
			t.Errorf("firing %d = %+v, want dedup %q, kind maintenance_stalled, no project", i, f, key)
		}
	}
}

func TestMaintenanceStalledHealthyIsQuiet(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	d := &TriggerDeps{Maintenance: &MaintenanceWatch{
		Beats:   func() []selfstat.BeatRecord { return nil },
		Started: now.Add(-time.Hour),
	}}
	if got := MaintenanceStalled(context.Background(), d, "self", now); len(got) != 0 {
		t.Fatalf("firings = %+v, want none on a server up for an hour", got)
	}
	if got := MaintenanceStalled(context.Background(), &TriggerDeps{}, "self", now); got != nil {
		t.Fatalf("no watch: firings = %+v, want nil", got)
	}
}

// On SaaS no customer org is paged for our maintenance; the stall is logged
// once per change instead (the evaluator calls the trigger once per org).
func TestMaintenanceStalledOnSaaSLogsOnceAndNeverPages(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	w := &MaintenanceWatch{SaaS: true, Beats: stalledBeats, Started: now.Add(-time.Hour)}
	d := &TriggerDeps{Maintenance: w}
	for _, org := range []string{"o1", "o2", "o3"} {
		if got := MaintenanceStalled(context.Background(), d, domain.OrgID(org), now); len(got) != 0 {
			t.Fatalf("SaaS org %s got firings %+v, want none", org, got)
		}
	}
	if n := strings.Count(buf.String(), `msg="maintenance stalled"`); n != 2 {
		t.Fatalf("logged %d stall lines over three orgs, want 2 (compact + pruner, once):\n%s", n, buf.String())
	}

	w.Beats = func() []selfstat.BeatRecord { return nil }
	MaintenanceStalled(context.Background(), d, "o1", now)
	if !strings.Contains(buf.String(), "every job is running again") {
		t.Fatalf("recovery not logged:\n%s", buf.String())
	}
}
