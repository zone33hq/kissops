// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// navHrefs returns every href in the header nav of a rendered page.
func navHrefs(t *testing.T, r *apptest.Resp) []string {
	t.Helper()
	doc := r.Body
	var out []string
	for _, line := range strings.Split(doc, "\n") {
		if strings.Contains(line, "hover:text-slate-100") && strings.Contains(line, "href=\"") {
			i := strings.Index(line, "href=\"") + len("href=\"")
			j := strings.Index(line[i:], "\"")
			out = append(out, line[i:i+j])
		}
	}
	return out
}

func TestJourneyProjectContextSurvivesDetailPages(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()
			pid := string(s.ProjectID)

			groupKey := walkIngestOneError(t, a, s)
			alertID := walkOpenOneAlert(t, a, s)

			// The Alerts tab carries the project like every other tab.
			errs := adm.Get("/errors?project=" + pid).MustOK()
			if !contains(navHrefs(t, errs), "/alerts?project="+pid) {
				t.Fatalf("Alerts tab lost the project: %v", navHrefs(t, errs))
			}

			// Entity pages keep the switcher on the entity's project.
			for _, path := range []string{"/groups/" + groupKey, "/alerts/" + alertID} {
				r := adm.Get(path).MustOK()
				if got := r.Select("header details.dropdown summary"); len(got) == 0 || got[0] != s.ProjectSlug {
					t.Fatalf("%s: switcher shows %v, want %q", path, got, s.ProjectSlug)
				}
				if !contains(navHrefs(t, r), "/projects/"+pid+"/warroom") {
					t.Fatalf("%s: Warroom tab missing: %v", path, navHrefs(t, r))
				}
			}
		})
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestJourneyAllProjectsViewsShowProjectAndPickers(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()
			pid := string(s.ProjectID)

			_ = walkIngestOneError(t, a, s)
			_ = walkOpenOneAlert(t, a, s)
			_, _ = walkCreateMonitor(t, a, s)

			// Lists in all-projects mode name the project on every row.
			adm.Get("/errors").MustOK().Contains(`href="/errors?project=`+pid+`"`, ">seed<")
			adm.Get("/alerts?scope=global").MustOK().Contains(`href="/alerts?project=` + pid + `"`)
			adm.Get("/monitors").MustOK().Contains(`href="/monitors?project=` + pid + `"`)

			// In project mode the Project column must not render.
			adm.Get("/alerts?project=" + pid).MustOK().
				NotContains(">Project</th>").
				Contains("this project")

			// Logs and Backups never pick a project for you.
			adm.Get("/logs").MustOK().
				Contains(`href="/logs?project=`+pid+`"`, "Choose a project").
				NotContains("The firehose is silent")
			adm.Get("/backups").MustOK().
				Contains(`href="/backups?project=`+pid+`"`, "Choose a project").
				NotContains("Select a project in the top nav")
		})
	}
}

func TestJourneyMonitorStatusIsConsistentAcrossPages(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()
			pid := string(s.ProjectID)
			_, _ = walkCreateMonitor(t, a, s) // a cron check that has never pinged

			adm.Get("/monitors?project=" + pid).MustOK().Contains("waiting for first ping").NotContains("&#9679; late")
			adm.Get("/projects/"+pid+"/warroom").MustOK().Contains("Waiting for first ping").NotContains("/ 1 late", "late ping")
			adm.Get("/").MustOK().Contains("Waiting for first ping")
		})
	}
}

func TestJourneyHumanDurationsAndLabels(t *testing.T) {
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			a := apptest.New(t, apptest.WithDialect(d))
			s := a.Seed()
			adm := a.Admin()
			pid := string(s.ProjectID)
			_ = walkOpenOneAlert(t, a, s)
			_, _ = walkCreateMonitor(t, a, s)

			adm.Get("/monitors?project="+pid).MustOK().NotContains("h0m0s", "m0s<")
			al := adm.Get("/alerts?scope=global").MustOK()
			al.NotContains("uptime_down", "cron_missed", ">Fired<")
			// The alert was opened seconds ago, so the relative time reads "just now".
			al.Contains("Open since", "just now")
		})
	}
}

// TestJourneyMonitorFormsAreInlineWithAdvanced verifies the Monitors page's
// kind switcher (Task 8): the HTTP form is the one visible by default, every
// other kind's add-form (cron, and each generic probes.Kind) starts hidden
// via the native `hidden` attribute until its tab is clicked.
func TestJourneyMonitorFormsAreInlineWithAdvanced(t *testing.T) {
	a := apptest.New(t)
	s := a.Seed()
	r := a.Admin().Get("/monitors?project=" + string(s.ProjectID)).MustOK()
	r.Contains(`id="uptime-form"`, `id="cron-form"`, ">Advanced<")
	r.NotContains(`w-[34rem]`, `w-[28rem]`)
	if strings.Contains(r.Body, `id="uptime-form" data-kind="uptime" hidden`) {
		t.Fatal("uptime form should start visible (it's the switcher's default tab)")
	}
	r.Contains(`id="cron-form" data-kind="cron" hidden`)
}

func TestJourneyChannelsSlackIsUrlOnlyAndTestable(t *testing.T) {
	a := apptest.New(t)
	_ = a.Seed()
	adm := a.Admin()

	// Kind cards for each preset; Slack form shows Name + URL, templates under Advanced.
	adm.Get("/channels").MustOK().Contains(
		`hx-get="/channels/new?kind=webhook&amp;preset=slack"`,
		`hx-get="/channels/new?kind=webhook&amp;preset=discord"`,
		`hx-get="/channels/new?kind=email"`)
	form := adm.Get("/channels/new?kind=webhook&preset=slack").MustOK()
	form.Contains(`name="preset_id" value="slack"`, `name="url_template"`, ">Advanced<")
	form.NotContains(`<select name="preset_id"`)
	adm.Get("/channels/new?kind=slack").MustOK().Contains(`name="preset_id" value="slack"`)

	// The Slack hint renders exactly once — the outer form copy, not a second
	// time from the Advanced fields block.
	if got := strings.Count(form.Body, "URL from Slack (Apps"); got != 1 {
		t.Fatalf("Slack hint rendered %d times in the form, want 1; body: %s", got, form.Body)
	}

	// A created= id that doesn't belong to this org's channel list must not
	// produce a Send-test banner (it would 404).
	adm.Get("/channels?created=ch_doesnotexist").MustOK().NotContains(`id="channel-created"`)

	// Save → redirect carries the new id → page offers Send test on the new row.
	r := adm.PostForm("/channels", url.Values{
		"kind": {"webhook"}, "preset_id": {"slack"}, "name": {"ops"},
		"method": {"POST"}, "url_template": {"https://hooks.slack.com/services/T/B/X"},
		"body_template": {`{"text": {{.Alert.Title | json}}}`},
	}).MustRedirect()
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, "/channels?created=ch_") {
		t.Fatalf("Location = %q, want /channels?created=ch_…", loc)
	}
	adm.Get(loc).MustOK().Contains(`id="channel-created"`, "Send test", "ops")
}

func TestJourneyLoginIsOneCenteredCard(t *testing.T) {
	a := apptest.New(t)
	r := a.SessionFromCookie("").Get("/login").MustOK()
	r.Contains("justify-center", "Email me a sign-in link instead", "<details")
	if n := strings.Count(r.Body, "autofocus"); n != 1 {
		t.Fatalf("want exactly one autofocus field, got %d", n)
	}
	if n := strings.Count(r.Body, `type="email"`); n != 2 {
		t.Fatalf("password form and magic-link form each need one email input, got %d", n)
	}
	if n := strings.Count(r.Body, "<label"); n != 3 {
		t.Fatalf("want 3 labelled fields (email, password, magic-link email), got %d", n)
	}
}

func TestJourneyDetailActionBars(t *testing.T) {
	a := apptest.New(t)
	s := a.Seed()
	adm := a.Admin()
	groupKey := walkIngestOneError(t, a, s)
	alertID := walkOpenOneAlert(t, a, s)

	g := adm.Get("/groups/" + groupKey).MustOK()
	g.NotContains(">go<", ">save<").Contains(`onchange="this.form.requestSubmit()"`, "Snooze")
	if strings.Index(g.Body, ">Activity<") > strings.Index(g.Body, "Stack trace") {
		t.Fatalf("Activity must render above the event list")
	}

	adm.Get("/alerts/" + alertID).MustOK().NotContains(">save<").Contains(`onchange="this.form.requestSubmit()"`)
}

// withNthEventID replaces the corpus envelope's baked-in event_id with a
// distinct same-length hex id derived from n. Grouping
// (internal/grouping.Normalize) hashes only exc/msg/stack, never event_id,
// so every post below still lands in the same error group — but
// internal/ingest/sentry.go's toErrorEvent uses event_id verbatim as
// domain.ErrorEvent.ID, and IngestError (internal/storage/sqlstore/errors.go)
// treats a repeat of the same id as an idempotent replay that short-circuits
// before adding a new event. Posting the identical corpus bytes N times (as
// journey_errors_test.go's withFreshEventID doc comment also notes) would
// therefore plateau at 1 event; each post here needs its own fresh id.
func withNthEventID(t *testing.T, raw []byte, n int) []byte {
	t.Helper()
	m := eventIDRe.FindSubmatch(raw)
	if m == nil {
		t.Fatal("withNthEventID: no event_id found in envelope")
	}
	old := m[1]
	suffix := []byte(fmt.Sprintf("%06x", n))
	fresh := append([]byte{}, old[:len(old)-len(suffix)]...)
	fresh = append(fresh, suffix...)
	return bytes.ReplaceAll(raw, old, fresh)
}

// TestJourneyErrorDetailCollapsesOlderEvents pins the boundary of the
// older-events collapse in error_detail.html's
// `{{if eq $idx 5}}…{{end}}` / `{{if gt (len .Events) 5}} … {{end}}` pairing:
// exactly 5 events must not show the collapse; a 6th event must show
// "Show 1 older event" (singular — "1 older events" reads as a typo) behind
// exactly one `<details class="mt-3">` wrapper; 8 events must show
// "Show 3 older events".
func TestJourneyErrorDetailCollapsesOlderEvents(t *testing.T) {
	a := apptest.New(t)
	s := a.Seed()
	adm := a.Admin()
	exp := readExpect(t, "python")
	base := corpusEnvelope(t, "python")

	post := func(n int) *apptest.Resp {
		a.Ingest().Envelope(s.DSNToken, withNthEventID(t, base, n)).MustStatus(http.StatusAccepted)
		return adm.Get("/groups/" + exp.GroupHash).MustOK()
	}

	var g *apptest.Resp
	for i := 1; i <= 5; i++ {
		g = post(i)
	}
	g.Contains("5 events").NotContains("older events")

	g = post(6)
	g.Contains("6 events", "Show 1 older event").NotContains("Show 1 older events")
	if n := strings.Count(g.Body, `<details class="mt-3">`); n != 1 {
		t.Fatalf("want exactly one older-events <details> wrapper at 6 events, got %d", n)
	}

	for i := 7; i <= 8; i++ {
		g = post(i)
	}
	g.Contains("8 events", "Show 3 older events")
}

func TestJourneyHomeHidesUntouchedDefaultProject(t *testing.T) {
	a := apptest.New(t)
	_ = a.Seed() // bootstrap "default" + "seed" exist
	adm := a.Admin()
	adm.Get("/").MustOK().Contains("Seed Project").NotContains(">Default</h2>")
	// The project is still reachable — only the card is hidden.
	adm.Get("/projects").MustOK().Contains(">Default<")
}

func TestJourneyErrorsListChips(t *testing.T) {
	a := apptest.New(t)
	s := a.Seed()
	_ = walkIngestOneError(t, a, s)
	r := a.Admin().Get("/errors?project=" + string(s.ProjectID)).MustOK()
	r.NotContains("NEW · first seen", "RESURFACED · returned")
	r.Contains(`title="First seen within the last 7 days"`, `title="Returned after 48h of quiet"`)
	head := r.Select("table thead th")
	if len(head) < 2 || head[0] != "Title" {
		t.Fatalf("first column should be Title, got %v", head)
	}
}

// TestJourneyMembersScopeIsCollapsed proves the per-row project-scope form on
// /members hides behind a <details> disclosure (summary states the scope
// instead of showing every checkbox inline) and the policy editor's user
// list is collapsed behind a "<N> selected" summary too.
//
// POST /members/invite (MembersHandler.Invite) only ever creates a pending
// domain.Invitation — it never becomes a member row, so it renders in the
// separate "Pending invitations" table, not the row this test needs. Per the
// brief's fallback, the member is created directly through a.C.Meta instead,
// the same way journey_scope_test.go seeds a scoped member: apptest.CreateUser
// both creates the user and adds the org "self" membership in one call.
func TestJourneyMembersScopeIsCollapsed(t *testing.T) {
	a := apptest.New(t)
	_ = a.Seed()
	adm := a.Admin()
	a.CreateUser("r1@example.com", "r1-pass-not-checked", domain.RoleResponder)
	r := adm.Get("/members").MustOK()
	r.NotContains("(none ticked = all projects)")
	r.Contains(`<details class="dropdown relative">`, "all projects · edit")
	pol := adm.Get("/policies/new").MustOK()
	pol.Contains("<summary", "selected</summary>", "0 selected</summary>")
	if strings.Contains(pol.Body, "<details open>") {
		t.Errorf("a fresh policy's users disclosure should be closed (0 selected); body=%s", pol.Body)
	}
}

func TestJourneyChromeConsistency(t *testing.T) {
	a := apptest.New(t)
	s := a.Seed()
	adm := a.Admin()
	if n := strings.Count(adm.Get("/rotations").MustOK().Body, "new rotation"); n != 1 {
		t.Fatalf("want one new-rotation CTA, got %d", n)
	}
	adm.Get("/").MustOK().Contains(`<main class="max-w-7xl mx-auto px-6 py-6">`)
	p := adm.Get("/projects/" + string(s.ProjectID)).MustOK()
	p.Contains(`<details class="mb-6 border border-indigo-900/60`, "Project settings</h2>")
	p.NotContains(`<summary class="flex`)
	if strings.Index(p.Body, "Default escalation policy") < strings.Index(p.Body, "Alert routing keys") {
		t.Fatalf("policy selector must sit in the settings section below routing keys")
	}
}
