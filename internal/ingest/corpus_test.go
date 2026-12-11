// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/grouping"
)

var updateCorpus = flag.Bool("update-corpus", false, "rewrite testdata/sdk/*_error.expect.json")

// knownBroken maps a corpus SDK name to why its subtest is skipped rather
// than fixed here. Each entry must point at the plan task tracking the fix.
var knownBroken = map[string]string{}

type corpusExpect struct {
	GroupHash   string `json:"group_hash"`
	Title       string `json:"title"`
	Culprit     string `json:"culprit"`
	Platform    string `json:"platform"`
	FramesCount int    `json:"frames_count"`
	ExcType     string `json:"exc_type"`
	ExcValue    string `json:"exc_value"`
}

// homeDirLeakRe finds a /Users/<name> or /home/<name> path segment so
// assertScrubbed can check what follows it, without depending on any
// environment variable of the machine running the test.
var homeDirLeakRe = regexp.MustCompile(`/(?:Users|home)/([^/"'\s]+)`)

// assertScrubbed checks the corpus-file scrub invariants directly, rather
// than via os.Getenv("USER"): an empty $USER (minimal containers, some CI
// runners) would degrade that check to Contains(raw, "@"), which the
// committed envelopes legitimately contain (@sentry, @opentelemetry,
// cafebabe@127.0.0.1) and would fail the test spuriously.
func assertScrubbed(t *testing.T, raw []byte) {
	t.Helper()
	if !bytes.Contains(raw, []byte("capture-host")) {
		t.Error("scrub failed: no capture-host marker found in corpus")
	}
	for _, m := range homeDirLeakRe.FindAllSubmatch(raw, -1) {
		if user := string(m[1]); user != "capture-user" {
			t.Errorf("scrub failed: home directory identity leaked into corpus (%q)", m[0])
		}
	}
	if h, err := os.Hostname(); err == nil && h != "" && bytes.Contains(raw, []byte(h)) {
		t.Errorf("scrub failed: host identity %q leaked into corpus", h)
	}
}

func corpusEnvelopes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("testdata/sdk/*_error.envelope")
	if err != nil || len(files) < 4 {
		t.Fatalf("corpus: want >= 4 error envelopes, got %v (%v)", files, err)
	}
	return files
}

// TestCorpusEnvelopesParse is the customer contract: one real envelope per
// SDK must keep producing the same error event and the same group hash.
func TestCorpusEnvelopesParse(t *testing.T) {
	h := grouping.NewHasher()
	for _, path := range corpusEnvelopes(t) {
		name := strings.TrimSuffix(filepath.Base(path), "_error.envelope")
		t.Run(name, func(t *testing.T) {
			if reason, ok := knownBroken[name]; ok {
				t.Skip(reason)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			payload, found, _, err := extractItemsFromEnvelope(raw)
			if err != nil || !found {
				t.Fatalf("extract: found=%v err=%v", found, err)
			}
			ev := payload.toErrorEvent(domain.OrgID("self"), domain.ProjectID("p1"))
			got := corpusExpect{
				GroupHash:   h.HashError(ev),
				Title:       grouping.TitleText(ev.ExcValue),
				Culprit:     grouping.Culprit(ev),
				Platform:    ev.Platform,
				FramesCount: len(ev.StackTrace),
				ExcType:     ev.ExcType,
				ExcValue:    ev.ExcValue,
			}
			expPath := strings.TrimSuffix(path, ".envelope") + ".expect.json"
			if *updateCorpus {
				out, _ := json.MarshalIndent(got, "", "  ")
				if err := os.WriteFile(expPath, append(out, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			rawExp, err := os.ReadFile(expPath)
			if err != nil {
				t.Fatalf("missing %s; run with -update-corpus", expPath)
			}
			var want corpusExpect
			if err := json.Unmarshal(rawExp, &want); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("parsed event drifted from expect file\n got %+v\nwant %+v", got, want)
			}
			if ev.Timestamp.IsZero() {
				t.Error("timestamp is zero")
			}
			if got.FramesCount == 0 {
				t.Error("no stack frames parsed; the SDK sent some")
			}
			assertScrubbed(t, raw)
		})
	}
}
