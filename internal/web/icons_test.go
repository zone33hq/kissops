// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package web

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var emojiRe = regexp.MustCompile("[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0000231A-\U000023FF]")

func TestNoEmojiInTemplatesOrHandlers(t *testing.T) {
	var files []string
	for _, g := range []string{"templates/*.html", "handlers/*.go"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	for _, f := range files {
		if filepath.Ext(f) == ".go" && len(f) > 8 && f[len(f)-8:] == "_test.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := emojiRe.FindIndex(b); loc != nil {
			t.Errorf("%s contains an emoji at byte %d: %q — use {{icon \"name\"}}", f, loc[0], string(b[loc[0]:loc[1]]))
		}
	}
}

func TestIconKnowsEveryName(t *testing.T) {
	for _, n := range []string{"globe", "zap", "scroll", "database", "clock", "server", "bell", "bell-off", "calendar", "radio", "newspaper", "rocket", "hourglass", "repeat", "moon", "alert-triangle", "check"} {
		if Icon(n) == "" {
			t.Errorf("Icon(%q) is empty", n)
		}
	}
	if Icon("nope") != "" {
		t.Errorf("unknown icon must render nothing, got %q", Icon("nope"))
	}
}
