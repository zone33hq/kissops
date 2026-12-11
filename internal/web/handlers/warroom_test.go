// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/web"
)

// newWarroomFixture wires a real WarroomHandler against a real in-memory
// SQLite store and the real templates, the same pattern monitorsFixture
// (monitors_test.go) uses: what's under test here is project_warroom.html's
// timeline colour classes, so a synthetic stub template would test nothing.
func newWarroomFixture(t *testing.T) (h *WarroomHandler, meta *sqlstore.MetaStore, events *sqlstore.EventStore, orgID domain.OrgID, pid domain.ProjectID) {
	t.Helper()
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	meta = sqlstore.NewMetaStore(db)
	events = sqlstore.NewEventStore(db)
	tmpl, err := web.Templates()
	if err != nil {
		t.Fatalf("templates: %v", err)
	}
	orgID = domain.OrgID("o1")
	if err := meta.CreateOrg(ctx, &domain.Org{ID: orgID, Name: "o1", Plan: "self_hosted", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	proj := &domain.Project{ID: "p1", OrgID: orgID, Slug: "acme", Name: "Acme", CreatedAt: time.Now().UTC()}
	if err := meta.CreateProject(ctx, proj); err != nil {
		t.Fatalf("create project: %v", err)
	}
	h = NewWarroomHandler(meta, events, tmpl)
	return h, meta, events, orgID, proj.ID
}

// warroomGet drives WarroomHandler.Show the way the router would for GET
// /projects/{id}/warroom, and returns the rendered body.
func warroomGet(t *testing.T, h *WarroomHandler, orgID domain.OrgID, pid domain.ProjectID) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/projects/"+string(pid)+"/warroom", nil)
	req.SetPathValue("id", string(pid))
	ctx := auth.WithUserForTest(req.Context(), domain.UserID("u_admin"))
	ctx = auth.WithActiveOrgForTest(ctx, orgID)
	ctx = context.WithValue(ctx, chromeKey{}, Chrome{CurrentProjectID: pid})
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	h.Show(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("warroom Show: status %d, body:\n%s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// warroomTimelineListMarker is the opening tag of the timeline's <ul>
// (project_warroom.html) — searched for so warroomTimelineSpan looks only at
// the actual rows, not the legend above it, which repeats each kind's name
// too ("<span><span class=\"...bg-rose-400...\"></span>error</span>").
const warroomTimelineListMarker = `<ul class="divide-y divide-slate-800/60 text-sm font-mono">`

// warroomTimelineSpan extracts the class attribute of the timeline row's
// kind badge <span> whose text content is kind ("error", "uptime", ...) —
// project_warroom.html renders {{.Kind}} as that span's only content, so the
// literal ">kind</span>" boundary is stable without a full HTML parser, once
// scoped past the legend.
func warroomTimelineSpan(body, kind string) (string, bool) {
	listStart := strings.Index(body, warroomTimelineListMarker)
	if listStart < 0 {
		return "", false
	}
	rows := body[listStart:]
	marker := ">" + kind + "</span>"
	end := strings.Index(rows, marker)
	if end < 0 {
		return "", false
	}
	start := strings.LastIndex(rows[:end], `<span class="`)
	if start < 0 {
		return "", false
	}
	return rows[start : end+len(marker)], true
}

// TestWarroomTimeline_ColourClassesDoNotBleedBetweenRowKinds is the
// regression test for the re-review finding on item 8's warroom fix: the
// original {{if .Active}}text-sky-300{{else}}text-slate-300{{end}} fired on
// every timeline row, not just Kind=="uptime" ones — .Active is the Go zero
// value (false) for error/alert/deploy/log rows, so every one of them picked
// up text-slate-300 too. Since text-slate-300 is emitted last in the shipped
// tailwind.css, it silently won the cascade over text-rose-300 (error),
// text-amber-300 (alert) and text-indigo-300 (deploy). The fix scopes the
// sky/slate pair to Kind=="uptime" — this proves an error row keeps its own
// colour and a late-cron row (Kind=="uptime", Active==false) still gets
// text-slate-300.
func TestWarroomTimeline_ColourClassesDoNotBleedBetweenRowKinds(t *testing.T) {
	h, meta, events, orgID, pid := newWarroomFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// An error row: timeline() sets Kind="error", Active stays the zero
	// value (false).
	if err := events.IngestError(ctx, &domain.ErrorEvent{
		ID: "ev_1", OrgID: orgID, ProjectID: pid, GroupKey: "grp_1",
		Timestamp: now, Level: "error", Message: "boom",
	}); err != nil {
		t.Fatalf("IngestError: %v", err)
	}

	// A late cron monitor: no ping ever recorded, CreatedAt set far enough
	// in the past that MonitorStateOf reads it as late against real
	// wall-clock time. MonitorsHandler/WarroomHandler both compute lateness
	// from a bare time.Now().UTC(), not apptest's fake clock (see
	// journey_monitor_test.go's monitorAlignClock doc comment), so backdating
	// CreatedAt — not advancing a clock — is what makes this row late.
	cron := &domain.PingMonitor{
		ID: "mon_cron", OrgID: orgID, ProjectID: pid, Name: "nightly", Kind: "cron",
		Token: "tok_cron", ExpectedEvery: 60 * time.Second, GraceWindow: 30 * time.Second,
		CreatedAt: now.Add(-5 * time.Minute),
	}
	if err := meta.UpsertPingMonitor(ctx, cron); err != nil {
		t.Fatalf("seed cron monitor: %v", err)
	}

	body := warroomGet(t, h, orgID, pid)

	errorRow, ok := warroomTimelineSpan(body, "error")
	if !ok {
		t.Fatalf("no error row found in timeline; body:\n%s", body)
	}
	if !strings.Contains(errorRow, "text-rose-300") {
		t.Errorf("error row lost its rose colour class: %s", errorRow)
	}
	if strings.Contains(errorRow, "text-slate-300") {
		t.Errorf("error row wrongly carries text-slate-300 (the item-8 regression): %s", errorRow)
	}

	cronRow, ok := warroomTimelineSpan(body, "uptime")
	if !ok {
		t.Fatalf("no late-cron (Kind=uptime, Active=false) row found in timeline; body:\n%s", body)
	}
	if !strings.Contains(cronRow, "text-slate-300") {
		t.Errorf("late cron row should still carry text-slate-300, got: %s", cronRow)
	}
	if strings.Contains(cronRow, "text-sky-300") {
		t.Errorf("late cron row (Active=false) must not carry the active-monitor colour: %s", cronRow)
	}
}

// TestWarroomCardLinks_KeepProjectSelection pins that every card link into a
// project-scoped list carries ?project=. Without it the list page renders
// org-wide and the top-nav switcher resets to "all projects".
func TestWarroomCardLinks_KeepProjectSelection(t *testing.T) {
	h, _, _, orgID, pid := newWarroomFixture(t)
	body := warroomGet(t, h, orgID, pid)

	re := regexp.MustCompile(`href="(/(?:monitors|errors|logs|backups|hosts|alerts)[^"]*)"`)
	seen := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		href := m[1]
		if !strings.Contains(href, "project="+string(pid)) {
			t.Errorf("card link %q drops the project selection", href)
		}
		seen[strings.SplitN(strings.TrimPrefix(href, "/"), "?", 2)[0]] = true
	}
	for _, kind := range []string{"monitors", "errors", "logs"} {
		if !seen[kind] {
			t.Errorf("no warroom card link to /%s rendered", kind)
		}
	}
}

type fakeStatusPages struct{ page *domain.StatusPage }

func (f fakeStatusPages) GetStatusPageByProject(context.Context, domain.OrgID, domain.ProjectID) (*domain.StatusPage, error) {
	if f.page == nil {
		return nil, domain.ErrNotFound
	}
	return f.page, nil
}

// The War Room links the project's public status page, and only a page that is
// actually served: a draft would 404 for whoever clicks.
func TestWarroomLinksThePublicStatusPage(t *testing.T) {
	h, _, _, orgID, pid := newWarroomFixture(t)
	for _, tc := range []struct {
		name string
		page *domain.StatusPage
		want string
	}{
		{"public", &domain.StatusPage{Slug: "acme", PublicToken: "abc123", PublicEnabled: true}, `href="/status/acme-abc123"`},
		{"draft", &domain.StatusPage{Slug: "acme", PublicToken: "abc123"}, ""},
		{"none", nil, ""},
	} {
		h.WithStatusPages(fakeStatusPages{tc.page})
		body := warroomGet(t, h, orgID, pid)
		has := strings.Contains(body, "data-status-page-link")
		if tc.want == "" && has {
			t.Errorf("%s: status page link rendered", tc.name)
		}
		if tc.want != "" && (!has || !strings.Contains(body, tc.want) || !strings.Contains(body, `target="_blank"`)) {
			t.Errorf("%s: want a new-tab link %s", tc.name, tc.want)
		}
	}
}
