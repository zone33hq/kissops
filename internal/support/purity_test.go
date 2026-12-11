// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"os/exec"
	"strings"
	"testing"
)

// TestPackageStaysPure is load-bearing, not hygiene.
//
// Where the public intake is hosted is an open decision (spec Q1: the app
// host, the marketing site, or a standalone service). That decision stays
// open only while this package can be imported by any of them. One import of
// internal/app or internal/storage closes it silently.
func TestPackageStaysPure(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{join .Deps \"\\n\"}}",
		"github.com/zone33hq/kissops/internal/support").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	forbidden := []string{
		"github.com/zone33hq/kissops/internal/app",
		"github.com/zone33hq/kissops/internal/storage",
		"github.com/zone33hq/kissops/internal/domain",
		"github.com/zone33hq/kissops/internal/web",
	}
	for _, dep := range strings.Split(string(out), "\n") {
		for _, bad := range forbidden {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				t.Fatalf("internal/support imports %s — that closes spec Q1. "+
					"Move whatever needs it into internal/support/collect.", dep)
			}
		}
	}
}
