// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/grouping"
	"github.com/zone33hq/kissops/internal/privacy"
)

// TestShieldKeepsCorpusGroupHashes pins that Shield never changes how a real
// SDK event groups when it carries no credentials: every corpus envelope must
// hash the same parsed (parseErrorEvent) and shielded (ShieldErrorEvent, as
// toErrorEvent does), and a second pass must be a no-op.
func TestShieldKeepsCorpusGroupHashes(t *testing.T) {
	h := grouping.NewHasher()
	for _, path := range corpusEnvelopes(t) {
		name := strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], "_error.envelope")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			payload, found, _, err := extractItemsFromEnvelope(raw)
			if err != nil || !found {
				t.Fatalf("extract: found=%v err=%v", found, err)
			}
			ev := payload.parseErrorEvent(domain.OrgID("self"), domain.ProjectID("p1"))
			before := h.HashError(ev)
			privacy.ShieldErrorEvent(ev)
			if after := h.HashError(ev); after != before {
				t.Fatalf("Shield changed the group hash of a credential-free corpus event: %s -> %s", before, after)
			}
			// Compare serialised snapshots: Shield mutates through pointers
			// and slices that a struct copy would share.
			once, _ := json.Marshal(ev)
			privacy.ShieldErrorEvent(ev)
			if twice, _ := json.Marshal(ev); string(twice) != string(once) {
				t.Fatal("second Shield pass changed the event")
			}
		})
	}
}
