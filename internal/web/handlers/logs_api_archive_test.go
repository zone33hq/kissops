// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"net/url"
	"testing"
	"time"
)

func TestParseAPIArchiveWindow(t *testing.T) {
	q := url.Values{"from": {"2026-08-14T00:00:00Z"}, "to": {"2026-08-15T00:00:00Z"}}
	since, until, err := parseAPIArchiveWindow(q)
	if err != nil || !since.Equal(time.Date(2026, 8, 14, 0, 0, 0, 0, time.UTC)) || !until.Equal(time.Date(2026, 8, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%v %v %v", since, until, err)
	}
	if _, _, err := parseAPIArchiveWindow(url.Values{"from": {"2026-08-14T00:00:00Z"}}); err == nil {
		t.Fatal("to is required")
	}
	// A long range keeps its most recent seven days for the scan.
	since, until, _ = parseAPIArchiveWindow(url.Values{"from": {"2026-08-01T00:00:00Z"}, "to": {"2026-09-01T00:00:00Z"}})
	if !until.Equal(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)) || !since.Equal(time.Date(2026, 8, 25, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("clamped to the most recent 7 days: %v -> %v", since, until)
	}
}
