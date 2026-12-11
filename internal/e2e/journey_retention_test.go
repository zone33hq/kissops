// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// retentionCorpusPath is a real python SDK envelope, shared with
// internal/ingest's own tests. Relative to this package's directory.
const retentionCorpusPath = "../ingest/testdata/sdk/python_error.envelope"

// retentionTimestampRe / retentionEventIDRe let retentionEnvelope rewrite the
// two fields that matter for this journey without reparsing the whole
// envelope: the SDK-supplied event timestamp (toErrorEvent in
// internal/ingest/sentry.go honours it verbatim via parseSentryTimestamp) and
// the event id (IngestError's replay guard is keyed on it, so two posts with
// the same id collapse into one event instead of two).
var (
	retentionTimestampRe = regexp.MustCompile(`"timestamp":"[^"]+"`)
	retentionEventIDRe   = regexp.MustCompile(`"event_id":"[^"]+"`)
	// retentionItemLengthRe strips the envelope item header's byte-accurate
	// "length" field. extractItemsFromEnvelope (internal/ingest/sentry.go)
	// reads exactly that many bytes for the item body when present; rewriting
	// the timestamp/event_id below changes the body's byte length, so the
	// original "length" would make the parser read past (or short of) the
	// body and fail. "length" is documented optional — omitting it falls
	// back to reading the line up to the next newline instead.
	retentionItemLengthRe = regexp.MustCompile(`,"length":\d+`)
)

// retentionEnvelope loads the corpus and stamps it with ts and eventID.
func retentionEnvelope(t *testing.T, ts time.Time, eventID string) []byte {
	t.Helper()
	raw, err := os.ReadFile(retentionCorpusPath)
	if err != nil {
		t.Fatalf("read corpus %s: %v", retentionCorpusPath, err)
	}
	raw = retentionItemLengthRe.ReplaceAll(raw, nil)
	raw = retentionTimestampRe.ReplaceAll(raw, []byte(`"timestamp":"`+ts.UTC().Format(time.RFC3339Nano)+`"`))
	raw = retentionEventIDRe.ReplaceAll(raw, []byte(`"event_id":"`+eventID+`"`))
	return raw
}

// TestJourneyRetentionPrunesOldErrorEvents ingests an error stamped 30 days
// old, sets a 7-day error retention policy, and proves the pruner removes
// that individual event while a fresh one ingested "now" survives.
//
// What actually disappears is narrower than "the error is gone": retention
// deletes error_events rows only (internal/retention/pruner.go's job list —
// internal/storage/sqlstore/prune.go — never touches error_groups), and
// retention.html says so ("Error groups are never pruned... A group keeps
// its title, counts and first/last-seen dates"). So /errors keeps listing
// the group by title before AND after the prune; what a post-prune read of
// the group detail page loses is the individual event's own fields —
// ServerName here, since it lives only on error_events, not error_groups.
func TestJourneyRetentionPrunesOldErrorEvents(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			oldTS := a.Clock.Now().Add(-30 * 24 * time.Hour)
			oldRaw := retentionEnvelope(t, oldTS, "e2e-retention-old")
			a.Ingest().Envelope(s.DSNToken, oldRaw).MustStatus(http.StatusAccepted)

			list := a.Admin().Get("/errors").MustOK()
			list.Contains("KeyError")

			href := list.Attr(`a[href^="/groups/"]`, "href")
			if href == "" {
				t.Fatal("errors list: could not find the group link")
			}
			groupKey := strings.TrimPrefix(href, "/groups/")

			// Pre-prune: the old event's own row renders on the detail page.
			// "capture-host" is this event's ServerName — set per-event, never
			// folded into the group row, so it is a clean proxy for "the raw
			// event is still there."
			a.Admin().Get("/groups/" + groupKey).MustOK().Contains("capture-host")

			a.Admin().PostForm("/settings/retention", url.Values{
				"errors_days":     {"7"},
				"app_log_days":    {"30"},
				"access_log_days": {"30"},
				"audit_log_days":  {"90"},
				"metrics_days":    {"30"},
				"pings_days":      {"30"},
			}).MustRedirect()

			a.TickPruner()

			// The old event's row is gone. Regression coverage: this subtest
			// is why retention.Pruner.Tick (internal/retention/pruner.go)
			// reads the policy under tenant.With(ctx, orgID) rather than the
			// bare incoming ctx — under Postgres RLS an unscoped read
			// resolved app.org_id to "" (or errored outright under
			// KISSOPS_RLS_STRICT), so GetRetentionPolicy came back
			// not-found, the org was silently `continue`d, and Prune never
			// ran for any org on the Postgres backend. See
			// TestTickReadsPolicyUnderTheOrgScope in
			// internal/retention/pruner_test.go for the unit-level
			// regression test.
			a.Admin().Get("/groups/" + groupKey).MustOK().NotContains("capture-host")
			// ...but the group itself survives the prune by design (see the
			// doc comment above) — still listed by title.
			a.Admin().Get("/errors").MustOK().Contains("KeyError")

			// A fresh event, ingested "now" under the same group, must survive
			// this policy (it is nowhere near 7 days old) — both immediately...
			freshRaw := retentionEnvelope(t, a.Clock.Now(), "e2e-retention-fresh")
			a.Ingest().Envelope(s.DSNToken, freshRaw).MustStatus(http.StatusAccepted)
			a.Admin().Get("/groups/" + groupKey).MustOK().Contains("capture-host")

			// ...and after another prune pass.
			a.TickPruner()
			a.Admin().Get("/groups/" + groupKey).MustOK().Contains("capture-host")
		})
	}
}
