// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// TestJourneySessionExpiry pins D7 of the token-model spec: a session row
// past its expires_at is refused by the middleware, and the retention
// pruner deletes it.
func TestJourneySessionExpiry(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		seed := a.Seed()
		// Anchor on the fixture's Clock, not real wall-clock time: TickPruner
		// ticks at Clock.Now(), which is pinned in the past (seedClockStart)
		// well before whenever the test actually runs. A session expired
		// only against real time can look unexpired to the pruner; anchoring
		// here keeps the real-time-based LookupSession/middleware path and
		// the Clock-driven pruner path looking at the same expired row.
		now := a.Clock.Now()
		expired := &domain.Session{
			Token: "expired-session-token", UserID: seed.AdminID,
			CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		}
		if err := a.C.Meta.CreateSession(a.Ctx(), expired); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		signed := auth.NewSigner(a.C.Cfg.CookieSecret).Sign(expired.Token)

		// The cookie is well signed, the row exists, and it is still refused.
		r := a.SessionFromCookie(signed).Get("/")
		if r.Code != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
			t.Fatalf("expired session: want 303 /login, got %d %q", r.Code, r.Header.Get("Location"))
		}
		// A live session is unaffected.
		a.Admin().Get("/").MustOK()

		// Prove DeleteExpiredSessions itself works, independent of whether
		// the pruner ever calls it: it removes exactly the one expired row
		// created above, and leaves the live admin session untouched.
		if n, err := a.C.Meta.DeleteExpiredSessions(a.Ctx(), time.Now().UTC()); err != nil || n != 1 {
			t.Fatalf("DeleteExpiredSessions: n=%d err=%v, want n=1 err=nil", n, err)
		}
		a.Admin().Get("/").MustOK()

		// Now prove the wiring: seed a second expired row and go through
		// TickPruner rather than calling the store directly. LookupSession
		// would report this row missing regardless of whether the pruner
		// deleted it — its query filters expires_at, so it can't
		// distinguish "deleted" from "merely too old to return" — so
		// observe the raw row instead: if WithSessions were not wired into
		// the pruner, this row would still be sitting in the table and the
		// direct DeleteExpiredSessions call below would report n=1, not 0.
		expired2 := &domain.Session{
			Token: "expired-session-token-2", UserID: seed.AdminID,
			CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		}
		if err := a.C.Meta.CreateSession(a.Ctx(), expired2); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		a.TickPruner()
		if n, err := a.C.Meta.DeleteExpiredSessions(a.Ctx(), time.Now().UTC()); err != nil || n != 0 {
			t.Fatalf("expired session row still present after prune: n=%d err=%v, want n=0 err=nil", n, err)
		}
	})
}
