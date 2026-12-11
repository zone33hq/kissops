// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// TestJourneyLogsTailAndContext posts a small batch of log lines through the
// real ingest endpoint, then drives the three read surfaces an admin uses to
// find them: the full page (firehose snapshot), the tail partial (newest
// only), and the context drawer (neighbours of one line, in order).
func TestJourneyLogsTailAndContext(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			// Real wall-clock time, not a.Clock: LogsHandler.Page and .Tail bound
			// their firehose read to time.Now(), independent of the fixture's
			// fake clock (see internal/web/handlers/logs.go), so the three lines
			// have to land inside that real window to be visible.
			base := time.Now().UTC()
			const source = "logsjourney-svc"
			a.Ingest().Logs(s.DSNToken, "app", logsPostBody(source, base)).MustStatus(http.StatusAccepted)

			list := a.Admin().Get("/logs?project=" + string(s.ProjectID)).MustOK()
			list.Contains("logsline-alpha", "logsline-beta", "logsline-gamma")

			// The list reads newest at the top.
			if g, a2 := strings.Index(list.Body, "logsline-gamma"), strings.Index(list.Body, "logsline-alpha"); g > a2 {
				t.Fatalf("log list is not newest-first: gamma=%d alpha=%d", g, a2)
			}

			// The tail advances a cursor across polls. The first poll from the
			// start of the buffer returns the batch and hands back its new
			// position; polling again with that position must return 204 and
			// swap nothing. The bug this pins: the cursor used to be frozen
			// into the hx-get URL at first render, so every 2s poll re-fetched
			// the same window and prepended the same rows again, for ever.
			tailBase := "/logs/tail?project=" + string(s.ProjectID)
			tail := a.Admin().Get(tailBase + "&since_seq=0").MustOK()
			tail.Contains("logsline-alpha", "logsline-beta", "logsline-gamma")
			if g, b := strings.Index(tail.Body, "logsline-gamma"), strings.Index(tail.Body, "logsline-beta"); g > b {
				t.Fatalf("tail batch is not newest-first: gamma=%d beta=%d", g, b)
			}

			a.Admin().Get(tailBase + "&since_seq=" + tailCursor(t, tail.Body)).
				MustStatus(http.StatusNoContent)

			ctxURL := "/logs/context?project=" + string(s.ProjectID) +
				"&source=" + url.QueryEscape(source) +
				"&ts=" + url.QueryEscape(base.Add(time.Second).Format(time.RFC3339Nano))
			ctxResp := a.Admin().Get(ctxURL).MustOK()
			ctxResp.Contains("logsline-alpha", "logsline-beta", "logsline-gamma")

			ia := strings.Index(ctxResp.Body, "logsline-alpha")
			ib := strings.Index(ctxResp.Body, "logsline-beta")
			ig := strings.Index(ctxResp.Body, "logsline-gamma")
			if !(ia >= 0 && ia < ib && ib < ig) {
				t.Fatalf("context rows out of order: alpha=%d beta=%d gamma=%d\nbody: %s", ia, ib, ig, ctxResp.Body)
			}
		})
	}
}

// logsPostBody builds a /v1/logs/app batch of three events sharing one
// source, one second apart starting at base, so the context journey has an
// unambiguous "middle" line to ask around.
func logsPostBody(source string, base time.Time) []byte {
	evt := func(offset time.Duration, raw string) string {
		ts := base.Add(offset).Format(time.RFC3339Nano)
		return `{"ts":"` + ts + `","level":"info","source":"` + source + `","raw":"` + raw + `"}`
	}
	return []byte(`{"events":[` +
		evt(0, "logsline-alpha") + "," +
		evt(time.Second, "logsline-beta") + "," +
		evt(2*time.Second, "logsline-gamma") +
		`]}`)
}

// tailCursor pulls the poll cursor out of a /logs/tail response. The tail
// hands its new position back in a hidden input swapped out of band, rather
// than in the URL: that is what lets consecutive polls advance instead of
// re-fetching the same window for ever.
func tailCursor(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `id="logs-cursor"`)
	if i < 0 {
		t.Fatalf("no cursor input in tail response: %s", body)
	}
	rest := body[i:]
	j := strings.Index(rest, `value="`)
	if j < 0 {
		t.Fatalf("cursor input carries no value: %s", body)
	}
	rest = rest[j+len(`value="`):]
	k := strings.Index(rest, `"`)
	if k < 0 {
		t.Fatalf("unterminated cursor value: %s", body)
	}
	return rest[:k]
}
