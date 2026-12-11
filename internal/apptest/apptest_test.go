// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

func TestFixtureBootsSeedsAndTicks(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			if s.DSNToken == "" || s.ProjectID == "" || s.ChannelID == "" {
				t.Fatalf("seed incomplete: %+v", s)
			}
			a.Admin().Get("/projects/" + string(s.ProjectID)).MustOK().Contains(s.DSNToken)
			a.Anon().Get("/projects").MustRedirect()
			a.TickEvaluator()
			a.TickEscalator()
			a.TickPruner() // must not panic on an empty org
			if got := a.Clock.Advance(time.Hour).Sub(a.Clock.Now()); got != 0 {
				t.Fatal("Advance must return the new now")
			}
		})
	}
}

// TestFixtureEscalatorDeliversToRecorder proves the seeded policy/channel and
// the escalator's Tick actually reach a.Notify — the whole point of wiring a
// RecordingNotifier in under kind "webhook" instead of the real registry.
func TestFixtureEscalatorDeliversToRecorder(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			_, err := a.C.Meta.OpenAlert(a.OrgCtx(s.OrgID), &domain.Alert{
				ID:          "al_recorder",
				OrgID:       s.OrgID,
				ProjectID:   s.ProjectID,
				Source:      domain.AlertSourceTrigger,
				Severity:    domain.SeverityError,
				Title:       "fixture smoke",
				DedupKey:    "fixture-smoke",
				OpenedAt:    a.Clock.Now(),
				LastFiredAt: a.Clock.Now(),
				PolicyID:    s.PolicyID,
			})
			if err != nil {
				t.Fatalf("OpenAlert: %v", err)
			}

			a.TickEscalator()

			sent := a.Notify.Sent()
			if len(sent) != 1 {
				t.Fatalf("Sent() = %d entries, want 1: %+v", len(sent), sent)
			}
			if sent[0].Channel.ID != s.ChannelID {
				t.Fatalf("delivered to channel %s, want %s", sent[0].Channel.ID, s.ChannelID)
			}
			if !sent[0].At.Equal(a.Clock.Now()) {
				t.Fatalf("At = %v, want Clock.Now() %v", sent[0].At, a.Clock.Now())
			}
		})
	}
}

// minimalEventEnvelope is the smallest envelope the Sentry-compatible ingest
// handler turns into an ErrorEvent: one "event" item carrying only an
// exception type. groupTitle (internal/storage/sqlstore/errors.go) renders a
// group with no message as just the exception type, so that's what the
// errors list page ends up showing.
const minimalEventEnvelope = `{}
{"type":"event"}
{"exception":{"values":[{"type":"FixtureBoomError","value":"boom"}]}}
`

// TestFixtureIngestIsVisibleImmediately proves Envelope's synchronous flush:
// no sleep, no retry, the ingested error is on the page the very next call.
func TestFixtureIngestIsVisibleImmediately(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()

			// The error-ingest path (bus.PublishError -> EventStore.IngestError)
			// is synchronous already, so this also pins that the endpoint's real
			// response code is 202 Accepted, not 200 - MustOK only allows 200/204.
			a.Ingest().Envelope(s.DSNToken, []byte(minimalEventEnvelope)).MustStatus(http.StatusAccepted)

			a.Admin().Get("/errors").MustOK().Contains("FixtureBoomError")
		})
	}
}

// TestFixtureUsersAndSessions exercises the three helpers later journeys need
// beyond Admin/Login: CreateUser + Login, SessionFromCookie for a cookie
// obtained out of band, and CreateMagicLink + the magic-link consume redirect.
func TestFixtureUsersAndSessions(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			a.Seed()

			const email, pass = "u@example.com", "pw-12345678"
			uid := a.CreateUser(email, pass, domain.RoleResponder)
			if uid == "" {
				t.Fatal("CreateUser returned empty UserID")
			}

			sess := a.Login(email, pass)
			if sess.Cookie() == "" {
				t.Fatal("Login returned a Session with no cookie")
			}
			sess.Get("/projects").MustOK()

			// SessionFromCookie must be able to drive requests as this user from
			// just the raw cookie value, without going through Login again.
			a.SessionFromCookie(sess.Cookie()).Get("/projects").MustOK()

			tok := a.CreateMagicLink(email)
			if tok == "" {
				t.Fatal("CreateMagicLink returned an empty token")
			}
			a.Anon().Get("/login/magic/" + tok).MustRedirect()
		})
	}
}
