// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
)

// shieldSecrets are credential values the journey sends through real ingest.
// Built by concatenation so repository secret scanners stay quiet.
var shieldSecrets = []string{
	"sk_" + "live_TESTONLY0000000000000000",
	"hunter2-secret", "reset-tok-98765", "abcDEF123456789xyz", "cookie-val-5555",
	"4242424242424242", "extra-key-77777", "pw-secret-1",
}

func assertNoShieldSecrets(t *testing.T, where, body string) {
	t.Helper()
	for _, s := range shieldSecrets {
		if strings.Contains(body, s) {
			t.Errorf("%s: credential %q survived ingest", where, s)
		}
	}
}

// TestJourneyShieldScrubsCredentialsAtIngest posts an error event and log
// lines full of credentials through the real ingest endpoints, then reads
// them back through every surface a human or an agent could use: the groups
// list, the event JSON, the logs JSON and the live tail. Nothing may come
// back but [Filtered].
func TestJourneyShieldScrubsCredentialsAtIngest(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			now := time.Now().UTC()

			event := `{"event_id":"feedfacefeedfacefeedfacefeedface","timestamp":"` + now.Format(time.RFC3339) + `","level":"error","platform":"python",
				"message":"charge failed with ` + shieldSecrets[0] + `",
				"exception":{"values":[{"type":"CardError","value":"declined","stacktrace":{"frames":[
					{"function":"charge","filename":"billing.py","lineno":12,"in_app":true,
					 "context_line":"stripe.api_key = '` + shieldSecrets[0] + `'",
					 "vars":{"password":"hunter2-secret","amount":42}}]}}]},
				"request":{"url":"https://shop.example/reset?token=reset-tok-98765","method":"POST",
					"headers":{"Authorization":"Bearer abcDEF123456789xyz","Content-Type":"application/json"},
					"cookies":"sessionid=cookie-val-5555","data":{"card_number":"4242424242424242","qty":1}},
				"extra":{"api_key":"extra-key-77777"},
				"breadcrumbs":{"values":[{"timestamp":"` + now.Format(time.RFC3339) + `","category":"http","message":"GET https://u:pw-secret-1@internal.example/x"}]}}`
			a.Ingest().Store(s.DSNToken, []byte(event)).MustStatus(http.StatusAccepted)

			groups := a.Admin().Get("/api/v1/groups").MustOK()
			assertNoShieldSecrets(t, "GET /api/v1/groups", groups.Body)
			var gl struct {
				Groups []struct {
					GroupKey string `json:"group_key"`
				} `json:"groups"`
			}
			if err := json.Unmarshal([]byte(groups.Body), &gl); err != nil || len(gl.Groups) == 0 {
				t.Fatalf("groups list: err=%v body=%s", err, groups.Body)
			}
			events := a.Admin().Get("/api/v1/groups/" + gl.Groups[0].GroupKey + "/events").MustOK()
			assertNoShieldSecrets(t, "GET /api/v1/groups/{key}/events", events.Body)
			events.Contains("[Filtered]", "application/json", "CardError")

			logs := `{"events":[
				{"ts":"` + now.Format(time.RFC3339Nano) + `","level":"info","source":"shield-journey","raw":"login user=bob GET /login?password=hunter2-secret"},
				{"ts":"` + now.Add(time.Millisecond).Format(time.RFC3339Nano) + `","level":"info","source":"shield-journey","raw":{"msg":"shield-journey-json","api_key":"extra-key-77777"}}
			]}`
			a.Ingest().Logs(s.DSNToken, "app", []byte(logs)).MustStatus(http.StatusAccepted)

			logsAPI := a.Admin().Get("/api/v1/logs?project=" + string(s.ProjectID) + "&since=1h").MustOK()
			logsAPI.Contains("shield-journey-json", "user=bob")
			assertNoShieldSecrets(t, "GET /api/v1/logs", logsAPI.Body)

			tail := a.Admin().Get("/logs/tail?project=" + string(s.ProjectID) + "&since_seq=0").MustOK()
			tail.Contains("shield-journey-json")
			assertNoShieldSecrets(t, "GET /logs/tail", tail.Body)
		})
	}
}
