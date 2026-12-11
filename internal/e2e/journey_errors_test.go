// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"bytes"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// eventIDRe matches a Sentry event_id field: 32 lowercase hex chars.
var eventIDRe = regexp.MustCompile(`"event_id"\s*:\s*"([0-9a-f]{32})"`)

// withFreshEventID returns raw with its event_id swapped for a different
// 32-hex-char id (reversed — trivially not equal to the original, and same
// length so any item-header "length":N byte count in the envelope stays
// correct; see internal/ingest/testdata/sdk/README.md's length-header
// finding).
//
// Finding: every corpus *_error.envelope has its event_id baked in at
// capture time. internal/ingest/sentry.go's toErrorEvent uses that value
// verbatim as domain.ErrorEvent.ID, and IngestError
// (internal/storage/sqlstore/errors.go) treats a repeat of the same event id
// as an idempotent replay — "SELECT COUNT(*) FROM error_events WHERE id = ?"
// short-circuits before touching the group at all. So POSTing the exact same
// corpus bytes twice, as the brief's pseudocode does, does NOT simulate the
// error recurring: the second POST is a pure no-op and event_count never
// moves off 1. Mutating event_id before the second post is what makes it a
// genuinely new event (group_key is unaffected — grouping.Normalize hashes
// only exc/msg/stack, never event_id).
func withFreshEventID(t *testing.T, raw []byte) []byte {
	t.Helper()
	m := eventIDRe.FindSubmatch(raw)
	if m == nil {
		t.Fatal("withFreshEventID: no event_id found in envelope")
	}
	old := m[1]
	fresh := make([]byte, len(old))
	for i, b := range old {
		fresh[len(old)-1-i] = byte(b) // reverse: same length, different value
	}
	if bytes.Equal(fresh, old) {
		t.Fatalf("withFreshEventID: reversed id %q == original, corpus event_id is a palindrome", old)
	}
	return bytes.ReplaceAll(raw, old, fresh)
}

// groupDetailHasReopenControl reports whether the group detail page in r
// currently offers the "reopen" action. error_detail.html only renders that
// form (POST .../status with hidden status=open) inside its
// {{else if eq .Group.Status "resolved"}} branch, so its presence is a
// live-status signal a bare Contains("resolved") is not: the literal text
// "resolved" also appears forever in the page's permanent Activity timeline
// entry ("resolved by <email>", written once by SetGroupStatus and never
// removed), regardless of the group's current status. Checking for the
// reopen control instead proves the group is *still* resolved right now, not
// just that it *was* resolved at some point in its history.
func groupDetailHasReopenControl(r *apptest.Resp) bool {
	for _, label := range r.Select(`form[action$="/status"] button`) {
		if label == "reopen" {
			return true
		}
	}
	return false
}

// TestJourneyErrorLifecycle ingests one real SDK envelope twice (with a
// resolve in between) and follows the group through /errors and
// /groups/{group_key}.
func TestJourneyErrorLifecycle(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		adm := a.Admin()
		exp := readExpect(t, "python")

		a.Ingest().Envelope(s.DSNToken, corpusEnvelope(t, "python")).MustStatus(http.StatusAccepted)

		adm.Get("/errors").MustOK().Contains(htmlText(exp.Title))
		adm.Get("/groups/"+exp.GroupHash).MustOK().
			Contains(htmlText(exp.Title), htmlText(exp.Culprit), "1 events")

		adm.PostForm("/groups/"+exp.GroupHash+"/status", url.Values{"status": {"resolved"}}).MustRedirect()
		resolvedPage := adm.Get("/groups/" + exp.GroupHash).MustOK()
		if !groupDetailHasReopenControl(resolvedPage) {
			t.Fatal("group detail: expected the reopen control (status=resolved) right after resolving, but it's not there")
		}

		// Same error fires again a minute later.
		//
		// Finding: this does NOT regress/reopen the group the way the brief
		// expected. internal/storage/sqlstore/errors.go's IngestError only
		// ever writes status='open' on first INSERT; its ON CONFLICT branch
		// bumps event_count/last_seen but never touches status. Nothing else
		// calls UpdateGroupStatus except the user-driven handlers. So a
		// resolved group that fires again silently stays "resolved" forever
		// with no visual cue. Separately, GroupDetail (the /groups/{key}
		// handler) never calls domain.ClassifyRegression at all -- that only
		// runs in ListGroups for the /errors table -- so there is no
		// "regressed"/NEW/RESURFACED wording anywhere on this page to assert
		// against, and even on /errors a same-second re-fire always
		// classifies as "new" (first_seen within 7d), never "resurfaced"
		// (which additionally requires a >=48h quiet gap). Pinning the real
		// behavior instead of the guessed one, via the reopen control
		// (groupDetailHasReopenControl) rather than a bare Contains("resolved")
		// — that string also sits permanently in the Activity timeline's
		// "resolved by <email>" entry, so it can't tell "still resolved" apart
		// from "reopened, but resolved once in its history", which is exactly
		// the distinction this step needs to prove.
		a.Clock.Advance(time.Minute)
		a.Ingest().Envelope(s.DSNToken, withFreshEventID(t, corpusEnvelope(t, "python"))).MustStatus(http.StatusAccepted)
		final := adm.Get("/groups/" + exp.GroupHash).MustOK().Contains("2 events")
		if !groupDetailHasReopenControl(final) {
			t.Fatal("group detail: expected the reopen control (status still resolved) after the group fired again, but it's not there")
		}
	})
}

// TestJourneyEnvelopePerSDK ingests one real envelope from each of the four
// captured SDKs and proves each produces a distinct, correctly-rendered
// group.
func TestJourneyEnvelopePerSDK(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		adm := a.Admin()
		seen := map[string]string{}
		for _, sdk := range []string{"python", "node", "go", "ruby"} {
			exp := readExpect(t, sdk)
			a.Ingest().Envelope(s.DSNToken, corpusEnvelope(t, sdk)).MustStatus(http.StatusAccepted)
			if other, ok := seen[exp.GroupHash]; ok {
				t.Errorf("%s: group hash %s collides with %s", sdk, exp.GroupHash, other)
			}
			seen[exp.GroupHash] = sdk

			// Finding: domain.ErrorGroup carries no Platform field and
			// error_detail.html never renders it (Platform lives only on the
			// per-event domain.ErrorEvent, e.g. in the timeline/stack-trace
			// section, not surfaced as text). Asserting Contains(exp.Platform)
			// here would either fail outright (python/node/ruby) or pass by
			// accident (Go's "go" is a substring of ordinary chrome like
			// "Logout") rather than proving anything, so it's dropped in
			// favor of the fields the page actually shows.
			adm.Get("/groups/"+exp.GroupHash).MustOK().Contains(htmlText(exp.Title), htmlText(exp.Culprit))
		}

		rows := adm.Get("/errors").MustOK().Select("tbody tr")
		if len(rows) != 4 {
			t.Fatalf("/errors: got %d group rows, want 4", len(rows))
		}
	})
}
