// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"bytes"
	"log"
	"log/slog"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/support/selfstat"
)

func TestLogPrintfFlowsThroughHandlerWithItsSite(t *testing.T) {
	prevFlags := log.Flags()
	prevDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prevDefault); log.SetFlags(prevFlags) })

	var out bytes.Buffer
	log.SetFlags(log.LstdFlags | log.Lshortfile) // must be set BEFORE SetDefault: the bridge captures PCs only then
	slog.SetDefault(slog.New(NewHandler(&out, false)))

	log.Printf("legacy line %d", 7)

	if !strings.Contains(out.String(), "legacy line 7") {
		t.Fatalf("log.Printf did not reach the handler:\n%s", out.String())
	}
	found := false
	for _, s := range selfstat.Log.Snapshot() {
		if strings.HasPrefix(s.Site, "bridge_test.go:") {
			found = true
		}
	}
	if !found {
		t.Fatal("log.Printf's call site was not counted for the support bundle")
	}
}
