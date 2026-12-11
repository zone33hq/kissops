// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package e2e_test: the org switcher and self-serve org creation.
package e2e_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// TestJourneyOrgSwitcherSelfHosted pins O1: self-hosted has no org
// self-service surface at all.
func TestJourneyOrgSwitcherSelfHosted(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		admin := a.Admin()
		admin.Get("/orgs/new").MustStatus(404)
		admin.PostForm("/orgs", url.Values{"name": {"Should 404"}}).MustStatus(404)
		admin.PostForm("/orgs/switch", url.Values{"org_id": {string(a.Seed().OrgID)}}).MustStatus(404)
	})
}

// TestJourneyOrgSwitcherSaaS covers O3 (switch, non-member refused), O8-O10
// (self-serve creation, name validation, the O9 limits).
func TestJourneyOrgSwitcherSaaS(t *testing.T) {
	forEachDialectSaaS(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		admin := a.Admin()

		// A second org the admin does NOT belong to: switching into it must
		// 404 and leave the cookie untouched — no Set-Cookie for active_org
		// at all (finding #4a), not just "the same value repeated".
		foreign := a.CreateOrgDirect(t, "org_foreign", "Foreign Co")
		refused := admin.PostForm("/orgs/switch", url.Values{"org_id": {string(foreign)}})
		refused.MustStatus(404)
		for _, sc := range refused.Header["Set-Cookie"] {
			if strings.HasPrefix(sc, "active_org=") {
				t.Fatalf("non-member switch set an active_org cookie: %q", sc)
			}
		}

		// Self-serve creation: name validation first (creates nothing).
		admin.PostForm("/orgs", url.Values{"name": {"   "}}).MustOK().Contains("Name must be 1 to 64 characters")

		// A real create through the HTTP flow, landing on the first-run page
		// with the new org active.
		created := admin.PostForm("/orgs", url.Values{"name": {"Second Co"}}).MustRedirect()
		if loc := created.Header.Get("Location"); loc != "/projects/new?welcome=1" {
			t.Fatalf("after create: Location = %q, want /projects/new?welcome=1", loc)
		}
		newOrgCookie := setCookieValue(t, created, "active_org")
		withNewOrg := admin.WithOrgCookie(newOrgCookie)
		withNewOrg.Get("/projects").MustOK().NotContains(s.ProjectSlug)

		// Switching back to the seed org works too.
		switchBack := admin.PostForm("/orgs/switch", url.Values{"org_id": {string(s.OrgID)}}).MustRedirect()
		backCookie := setCookieValue(t, switchBack, "active_org")
		admin.WithOrgCookie(backCookie).Get("/projects").MustOK().Contains(s.ProjectSlug)

		// O9: two more (three created total, counting "Second Co" above)
		// exhausts the 24h limit; the fourth is refused.
		for i := 0; i < 2; i++ {
			admin.PostForm("/orgs", url.Values{"name": {"Filler"}}).MustRedirect()
		}
		admin.PostForm("/orgs", url.Values{"name": {"One Too Many"}}).MustOK().Contains("Limit reached, contact support")
	})
}

// TestJourneyOrgSwitcherHeaderShowsActiveOrgName pins finding #4b: switching
// to an org the admin actually belongs to must not just 200/redirect — the
// chrome's org switcher (the last "details.dropdown summary" in the header;
// base.html renders it after the project switcher, mobile menu and Settings
// dropdown, and self-serve org creation here leaves the new org with no
// project, so nothing after it can render a same-named "details.dropdown")
// must show that org's name on the very next page load.
func TestJourneyOrgSwitcherHeaderShowsActiveOrgName(t *testing.T) {
	forEachDialectSaaS(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		admin := a.Admin()

		const memberOrgName = "Member Org"
		memberOrg := a.CreateOrgDirect(t, "org_member", memberOrgName)
		if err := a.C.Meta.AddMembership(a.OrgCtx(memberOrg), &domain.Membership{
			OrgID: memberOrg, UserID: s.AdminID, Role: domain.RoleViewer, JoinedAt: a.Clock.Now(), Source: "manual",
		}); err != nil {
			t.Fatalf("AddMembership: %v", err)
		}

		switched := admin.PostForm("/orgs/switch", url.Values{"org_id": {string(memberOrg)}}).MustRedirect()
		cookie := setCookieValue(t, switched, "active_org")

		home := admin.WithOrgCookie(cookie).Get("/").MustOK()
		got := home.Select("header details.dropdown summary")
		if len(got) == 0 || got[len(got)-1] != memberOrgName {
			t.Fatalf("switcher summary = %v, want last entry %q", got, memberOrgName)
		}
	})
}

// TestJourneyOrgSwitcherOwnedLimit pins finding #4c: a user already owning
// 10 orgs is refused an 11th, with the O9 message, and nothing is created —
// even though none of the 10 came through the "created" self-serve source,
// so the 3-per-24h throttle above is not what trips this.
func TestJourneyOrgSwitcherOwnedLimit(t *testing.T) {
	forEachDialectSaaS(t, func(t *testing.T, a *apptest.App) {
		uid := a.CreateUser("owner10@example.com", "test-pass-12345", domain.RoleViewer)

		for i := 0; i < 10; i++ {
			orgID := domain.OrgID(fmt.Sprintf("org_owned_%d", i))
			a.CreateOrgDirect(t, orgID, fmt.Sprintf("Owned %d", i))
			if err := a.C.Meta.AddMembership(a.OrgCtx(orgID), &domain.Membership{
				OrgID: orgID, UserID: uid, Role: domain.RoleOwner, JoinedAt: a.Clock.Now(), Source: "manual",
			}); err != nil {
				t.Fatalf("AddMembership %s: %v", orgID, err)
			}
		}
		if owned, err := a.C.Meta.CountOrgsOwned(a.Ctx(), uid); err != nil || owned != 10 {
			t.Fatalf("CountOrgsOwned = %d, %v; want 10", owned, err)
		}

		sess := a.Login("owner10@example.com", "test-pass-12345")
		sess.PostForm("/orgs", url.Values{"name": {"Eleventh"}}).MustOK().Contains("Limit reached, contact support")

		if owned, err := a.C.Meta.CountOrgsOwned(a.Ctx(), uid); err != nil || owned != 10 {
			t.Fatalf("after refused create: CountOrgsOwned = %d, %v; want unchanged 10", owned, err)
		}
	})
}
