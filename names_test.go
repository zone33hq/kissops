// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package kissops

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// oldNames are retired spellings: the CLI's verbs belong to kissops-cli, not
// to the server binary, and downloads live under /dl/. None of them may come
// back in a shipped file.
var oldNames = []*regexp.Regexp{
	// The CLI is kissops-cli; `kissops <verb>` is the server, which has none of these.
	regexp.MustCompile(`(^|[^\w./~-])kissops (init|validate|apply|export|login|apikey|agent-key|schema|mcp)\b`),
	// Downloads live under /dl/.
	regexp.MustCompile(`/cli/install\.sh|/cli/kissops`),
}

// oldNamesExempt are the paths allowed to carry an old name: history (an
// applied migration is never edited) and this file.
var oldNamesExempt = []string{
	"CHANGELOG.md",
	"internal/storage/sqlstore/migrations/",
	"internal/storage/postgres/migrations/",
	"names_test.go",
}

// TestNoOldNames fails on any tracked or new (not ignored) file that still
// uses a retired name.
func TestNoOldNames(t *testing.T) {
	out, err := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		t.Skipf("git ls-files: %v", err)
	}
	for _, name := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if exempt(name) {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil || bytes.IndexByte(b, 0) >= 0 { // deleted in the worktree, or binary
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			for _, re := range oldNames {
				if re.MatchString(line) {
					t.Errorf("%s:%d: old name %q: %s", name, i+1, re.FindString(line), strings.TrimSpace(line))
				}
			}
		}
	}
}

func exempt(name string) bool {
	for _, p := range oldNamesExempt {
		if name == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(name, p)) {
			return true
		}
	}
	return false
}
