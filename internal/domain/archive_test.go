// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"testing"
	"time"
)

func TestHourPartition_KeyAndBounds(t *testing.T) {
	p := HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit",
		Day: time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC), Hour: 13}
	if got, want := p.ObjectKey("acme/prod"), "acme/prod/org_id=o1/project_id=p1/category=audit/dt=2026-09-10/hh=13/logs.jsonl.gz"; got != want {
		t.Fatalf("key: got %q want %q", got, want)
	}
	if got, want := p.ObjectKey(""), "org_id=o1/project_id=p1/category=audit/dt=2026-09-10/hh=13/logs.jsonl.gz"; got != want {
		t.Fatalf("key no prefix: got %q want %q", got, want)
	}
	if got, want := p.ObjectKey("/slashes/"), "slashes/org_id=o1/project_id=p1/category=audit/dt=2026-09-10/hh=13/logs.jsonl.gz"; got != want {
		t.Fatalf("key trimmed prefix: got %q want %q", got, want)
	}
	if !p.Start().Equal(time.Date(2026, 9, 10, 13, 0, 0, 0, time.UTC)) || !p.End().Equal(time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)) {
		t.Fatalf("bounds: %v %v", p.Start(), p.End())
	}
	if p.DayString() != "2026-09-10" {
		t.Fatalf("day: %s", p.DayString())
	}
}

func TestManifestKey(t *testing.T) {
	got := ManifestKey("acme", "o1", time.Date(2026, 9, 10, 5, 0, 0, 0, time.UTC))
	if want := "acme/org_id=o1/_manifest/2026-09-10.jsonl"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestArchiveDest_ArchivesCategory(t *testing.T) {
	d := &ArchiveDest{Enabled: true, Categories: []string{"access"}}
	if !d.ArchivesCategory("audit") {
		t.Fatal("audit must always be archived on an enabled destination")
	}
	if !d.ArchivesCategory("access") || d.ArchivesCategory("app") {
		t.Fatal("access on, app off")
	}
	d.Enabled = false
	if d.ArchivesCategory("audit") {
		t.Fatal("disabled destination archives nothing")
	}
	var nilDest *ArchiveDest
	if nilDest.ArchivesCategory("audit") {
		t.Fatal("nil destination archives nothing")
	}
}

func TestRowFilter_Match(t *testing.T) {
	base := LogEvent{Timestamp: time.Date(2026, 9, 10, 13, 5, 0, 0, time.UTC), Level: "info", Raw: []byte(`{"actor":"alice","action":"login"}`)}
	cases := []struct {
		name string
		f    RowFilter
		want bool
	}{
		{"empty matches", RowFilter{}, true},
		{"level match", RowFilter{Level: "info"}, true},
		{"level mismatch", RowFilter{Level: "error"}, false},
		{"substring", RowFilter{Search: "alice"}, true},
		{"substring miss", RowFilter{Search: "bob"}, false},
		{"since after", RowFilter{Since: base.Timestamp.Add(time.Minute)}, false},
		{"until before", RowFilter{Until: base.Timestamp}, false},
		{"in window", RowFilter{Since: base.Timestamp.Add(-time.Minute), Until: base.Timestamp.Add(time.Minute)}, true},
	}
	for _, c := range cases {
		if got := c.f.Match(base); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
