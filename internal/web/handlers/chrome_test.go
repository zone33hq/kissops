// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestPageKindFromPathUsage guards the nav-reachability fix: before this,
// pageKindFromPath had no /usage case, so visiting /usage classified as ""
// (org-wide) and the project switcher's links fell back to warroom instead of
// staying on /usage. Table includes a few existing kinds alongside it so a
// future edit to the switch can't silently regress one while "fixing"
// another.
func TestPageKindFromPathUsage(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/usage", "usage"},
		{"/usage/refresh", "usage"},
		{"/alerts", "alerts"},
		{"/backups", "backups"},
		{"/", ""},
	}
	for _, tc := range cases {
		if got := pageKindFromPath(tc.path); got != tc.want {
			t.Errorf("pageKindFromPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestMergeChromeHonoursProjectOverride(t *testing.T) {
	ctx := context.WithValue(context.Background(), chromeKey{}, Chrome{CurrentProjectID: ""})
	data := MergeChrome(ctx, map[string]any{"ChromeProjectID": domain.ProjectID("p_x")})
	if got := data["CurrentProjectID"]; got != "p_x" {
		t.Fatalf("CurrentProjectID = %v, want p_x", got)
	}
	// An empty override never clears a project the URL already named.
	ctx = context.WithValue(context.Background(), chromeKey{}, Chrome{CurrentProjectID: "p_url"})
	data = MergeChrome(ctx, map[string]any{"ChromeProjectID": domain.ProjectID("")})
	if got := data["CurrentProjectID"]; got != "p_url" {
		t.Fatalf("CurrentProjectID = %v, want p_url", got)
	}
}
