// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"testing"
)

// envKeyLiteral matches a quoted SCREAMING_SNAKE token — the shape every
// environment variable name in config.go has.
//
// A source scan rather than an AST walk for os.Getenv("LITERAL"), because
// config.go reads the environment through two indirections that such a walk
// cannot follow: getEnv(key, def) takes the name as a parameter, and
// archiveEnv() ranges over a []string of eleven archive keys. Those paths
// hold KISSOPS_ARCHIVE_ACCESS_KEY and KISSOPS_ARCHIVE_SECRET_KEY, so an
// AST matcher would have silently exempted two credentials — exactly the
// failure this test exists to prevent. The scan is deliberately
// over-inclusive; every token it finds today is a real env var.
var envKeyLiteral = regexp.MustCompile(`"([A-Z][A-Z0-9_]{2,})"`)

// TestEveryConfigKeyIsClassified is the test that makes the redaction promise
// true a year from now.
//
// Adding an environment variable without deciding whether it is safe or
// secret breaks the build, which is the only mechanism that reliably outlasts
// the memory of why the rule exists.
func TestEveryConfigKeyIsClassified(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)

	// Every file that reads the environment at server runtime. cmd/agent is
	// deliberately absent: it is a separate process whose environment never
	// enters a server's bundle, and internal/apptest is test-only.
	sources := []string{
		filepath.Join(filepath.Dir(thisFile), "..", "app", "config.go"),
		filepath.Join(filepath.Dir(thisFile), "..", "storage", "postgres", "rlsdriver.go"),
	}

	seen := map[string]bool{}
	var unclassified []string
	for _, srcPath := range sources {
		src, err := os.ReadFile(srcPath)
		if err != nil {
			t.Fatalf("read %s: %v", srcPath, err)
		}
		for _, m := range envKeyLiteral.FindAllStringSubmatch(string(src), -1) {
			key := m[1]
			if seen[key] {
				continue
			}
			seen[key] = true
			if _, ok := EnvClassification[key]; !ok {
				unclassified = append(unclassified, key)
			}
		}
	}

	// Guard the guard: a scan that matches nothing would pass forever.
	if len(seen) < 40 {
		t.Fatalf("found only %d env keys in %v — the scan is broken, not the allowlist", len(seen), sources)
	}

	sort.Strings(unclassified)
	if len(unclassified) > 0 {
		t.Fatalf("these config keys are not classified in EnvClassification "+
			"(internal/support/allowlist.go): %v\n"+
			"Decide for each: ClassSafe puts the value in every support bundle; "+
			"ClassSecret emits only \"set\"/\"unset\". When in doubt, choose ClassSecret.",
			unclassified)
	}
}
