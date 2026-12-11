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

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/web"
)

// statusPublicFixture wraps a real in-memory SQLite store + real parsed
// templates — the same pattern monitorsFixture uses, for the same reason: a
// synthetic stub store/template would not exercise fillUptime90's reading of
// the real daily rollup.
type statusPublicFixture struct {
	t      *testing.T
	ctx    context.Context
	meta   *sqlstore.MetaStore
	events *sqlstore.EventStore
	status *sqlstore.StatusStore
	orgID  domain.OrgID
	projID domain.ProjectID
}

func newStatusPublicFixture(t *testing.T) (*StatusPublicHandler, *statusPublicFixture) {
	t.Helper()
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	meta := sqlstore.NewMetaStore(db)
	events := sqlstore.NewEventStore(db)
	status := sqlstore.NewStatusStore(db)
	tmpl, err := web.Templates()
	if err != nil {
		t.Fatalf("templates: %v", err)
	}
	orgID := domain.OrgID("o1")
	if err := meta.CreateOrg(ctx, &domain.Org{ID: orgID, Name: "o1", Plan: "self_hosted", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	proj := &domain.Project{ID: "p1", OrgID: orgID, Slug: "acme", Name: "Acme", CreatedAt: time.Now().UTC()}
	if err := meta.CreateProject(ctx, proj); err != nil {
		t.Fatalf("create project: %v", err)
	}
	h := NewStatusPublicHandler(meta, status, tmpl)
	s := &statusPublicFixture{t: t, ctx: ctx, meta: meta, events: events, status: status, orgID: orgID, projID: proj.ID}
	return h, s
}

func (s *statusPublicFixture) seedUptimeMonitor(id domain.PingMonitorID, name string, every time.Duration) *domain.PingMonitor {
	s.t.Helper()
	m := &domain.PingMonitor{
		ID: id, OrgID: s.orgID, ProjectID: s.projID, Name: name, Kind: "uptime",
		Token: "tok_" + string(id), URL: "https://" + string(id) + ".example.com", Method: "GET",
		ExpectedEvery: every, GraceWindow: 30 * time.Second, ExpectedStatus: 200, TimeoutSeconds: 10,
		CreatedAt: time.Now().UTC().AddDate(0, 0, -100),
	}
	if err := s.meta.UpsertPingMonitor(s.ctx, m); err != nil {
		s.t.Fatalf("seed uptime monitor: %v", err)
	}
	return m
}

func (s *statusPublicFixture) seedCronMonitor(id domain.PingMonitorID, name string) *domain.PingMonitor {
	s.t.Helper()
	m := &domain.PingMonitor{
		ID: id, OrgID: s.orgID, ProjectID: s.projID, Name: name, Kind: "cron",
		Token:         "tok_" + string(id),
		ExpectedEvery: time.Hour, GraceWindow: 10 * time.Minute,
		CreatedAt: time.Now().UTC().AddDate(0, 0, -10),
	}
	if err := s.meta.UpsertPingMonitor(s.ctx, m); err != nil {
		s.t.Fatalf("seed cron monitor: %v", err)
	}
	return m
}

func (s *statusPublicFixture) seedPing(monID domain.PingMonitorID, at time.Time, status string, ms int64) {
	s.t.Helper()
	if err := s.events.RecordPing(s.ctx, &domain.PingEvent{
		OrgID: s.orgID, MonitorID: monID, Timestamp: at, Status: status, DurationMS: ms,
	}); err != nil {
		s.t.Fatalf("seed ping: %v", err)
	}
}

func (s *statusPublicFixture) createPage() *domain.StatusPage {
	s.t.Helper()
	p := &domain.StatusPage{
		ID: "page1", OrgID: s.orgID, ProjectID: s.projID,
		Slug: "acme", Name: "Acme Status",
		PublicToken: domain.NewPublicToken(), PublicEnabled: true,
	}
	if err := s.status.CreateStatusPage(s.ctx, p); err != nil {
		s.t.Fatalf("create status page: %v", err)
	}
	return p
}

func (s *statusPublicFixture) createComponent(page *domain.StatusPage, name string, monID domain.PingMonitorID, pos int) *domain.StatusComponent {
	s.t.Helper()
	c := &domain.StatusComponent{
		ID: domain.StatusComponentID("c_" + name), OrgID: s.orgID,
		StatusPageID: page.ID, Name: name, Position: pos, MonitorID: monID,
	}
	if err := s.status.CreateComponent(s.ctx, c); err != nil {
		s.t.Fatalf("create component: %v", err)
	}
	return c
}

// getPublic drives StatusPublicHandler.Page directly, the way the real route
// does for GET /status/{key} — key is "{slug}-{token}".
func (s *statusPublicFixture) getPublic(h *StatusPublicHandler, page *domain.StatusPage) string {
	s.t.Helper()
	key := page.Slug + "-" + page.PublicToken
	req := httptest.NewRequest(http.MethodGet, "/status/"+key, nil)
	req.SetPathValue("key", key)
	rec := httptest.NewRecorder()
	h.Page(rec, req)
	if rec.Code != http.StatusOK {
		s.t.Fatalf("GET /status/%s: %d body=%s", key, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// TestStatusPublic_DowntimeUsesTheRealProbeInterval is D1's trap, and it bites
// in the opposite direction to the obvious reading.
//
// Downtime is failed samples × how often the monitor is ACTUALLY probed. That
// is not a constant minute, and it is not the configured interval either: the
// runner floors every monitor at its tick period (probes.EffectiveInterval),
// so a monitor configured for 15s is still probed once a minute and each of
// its samples stands for a minute. Eight missed probes on a 15s monitor are
// eight minutes down, not two — publishing two would be a quarter of the truth
// in the unit readers trust most.
//
// If the runner ever gains a sub-minute tick, EffectiveInterval is the single
// place that changes and this test follows it.
func TestStatusPublic_DowntimeUsesTheRealProbeInterval(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	mon := s.seedUptimeMonitor("mon1", "API", 15*time.Second)
	page := s.createPage()
	s.createComponent(page, "API", mon.ID, 0)

	now := time.Now().UTC()
	for i := 0; i < 8; i++ {
		s.seedPing(mon.ID, now.Add(-time.Duration(i+1)*time.Minute), "fail", 0)
	}
	s.seedPing(mon.ID, now.Add(-20*time.Minute), "ok", 92)

	body := s.getPublic(h, page)
	stripped := stripTitleAttrs(body)
	if !strings.Contains(stripped, "8 min down") {
		t.Fatalf("want '8 min down' (8 fails x the real 60s cadence) in body; body:\n%s", body)
	}
	if strings.Contains(stripped, "2 min down") {
		t.Fatalf("downtime used the configured 15s instead of the 60s the runner actually probes at, understating downtime 4x; body:\n%s", body)
	}
	// D1: the published latency is the exact mean, not a bucket percentile.
	if !strings.Contains(stripped, "avg 92 ms") {
		t.Fatalf("want 'avg 92 ms' (mean latency, in the body) in body; body:\n%s", body)
	}
}

// TestStatusPublic_LatencySparklineRendersOnlyWithData is D2: a second
// sparkline (one <polyline>) renders under the uptime bar only for a
// component whose monitor has latency to show — not for an unlinked one.
func TestStatusPublic_LatencySparklineRendersOnlyWithData(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	mon := s.seedUptimeMonitor("mon1", "API", 60*time.Second)
	page := s.createPage()
	s.createComponent(page, "API", mon.ID, 0)
	s.createComponent(page, "Unlinked", "", 1)

	now := time.Now().UTC()
	s.seedPing(mon.ID, now.Add(-time.Hour), "ok", 42)

	body := s.getPublic(h, page)
	if n := strings.Count(body, "<polyline"); n != 1 {
		t.Fatalf("want exactly 1 latency <polyline> (API only), got %d; body:\n%s", n, body)
	}
}

// TestStatusPublic_CronComponentShowsHeartbeatNotBlankPercentage is D3: cron
// fails by silence, so no percentage is honest for it. The figure column
// must read "heartbeat · last seen ..." instead of a blank/empty cell, while
// the 90-day bar itself is still rendered (silence is still red, that part
// is true).
func TestStatusPublic_CronComponentShowsHeartbeatNotBlankPercentage(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	mon := s.seedCronMonitor("mon1", "Nightly backup")
	page := s.createPage()
	s.createComponent(page, "Nightly backup", mon.ID, 0)

	now := time.Now().UTC()
	s.seedPing(mon.ID, now.Add(-4*time.Minute), "ok", 0)

	body := s.getPublic(h, page)
	if !strings.Contains(body, "heartbeat") || !strings.Contains(body, "last seen") {
		t.Fatalf("want a 'heartbeat ... last seen' caption for the cron component; body:\n%s", body)
	}
	// The headline figure (outside any hover) must not be a percentage — the
	// per-day tooltips keep their own existing "100.00%" detail regardless of
	// kind (dayTooltip, unchanged by this spec), so only the stripped body is
	// checked here.
	if regexp.MustCompile(`\d+\.\d{2}%`).MatchString(stripTitleAttrs(body)) {
		t.Fatalf("cron component must not show a headline percentage figure; body:\n%s", body)
	}
	if !strings.Contains(body, "flex gap-px h-6") {
		t.Fatalf("the 90-day history bar must still render for cron; body:\n%s", body)
	}
}

// TestStatusPublic_MonitorYoungerThanItsWindow covers a monitor created only
// 3 days ago on a page with a 90-day window: the figure must be computed
// only over the samples that actually exist, not claim 90 days of history.
func TestStatusPublic_MonitorYoungerThanItsWindow(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	mon := s.seedUptimeMonitor("mon1", "API", 60*time.Second)
	mon.CreatedAt = time.Now().UTC().AddDate(0, 0, -3)
	if err := s.meta.UpsertPingMonitor(s.ctx, mon); err != nil {
		t.Fatalf("update monitor created_at: %v", err)
	}
	page := s.createPage()
	s.createComponent(page, "API", mon.ID, 0)

	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		s.seedPing(mon.ID, now.AddDate(0, 0, -i).Add(-time.Hour), "ok", 10)
	}

	body := s.getPublic(h, page)
	if !strings.Contains(body, "3 checks") {
		t.Fatalf("want '3 checks' (only the samples that exist); body:\n%s", body)
	}
	if !strings.Contains(body, "100.00%") {
		t.Fatalf("want 100%% uptime (all 3 probes ok); body:\n%s", body)
	}
}

// TestStatusPublic_UnlinkedComponentRendersWithoutNumbers covers a component
// with no monitor at all: it must render (name, status dot) without crashing
// and without any of the new D1/D2 numbers, which have nothing to measure.
func TestStatusPublic_UnlinkedComponentRendersWithoutNumbers(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	page := s.createPage()
	s.createComponent(page, "Website", "", 0)

	body := s.getPublic(h, page)
	if !strings.Contains(body, "Website") {
		t.Fatalf("component name must render; body:\n%s", body)
	}
	if strings.Contains(body, "min down") || strings.Contains(body, "avg ") || strings.Contains(body, "<polyline") {
		t.Fatalf("unlinked component must not show downtime/latency numbers; body:\n%s", body)
	}
}

// TestStatusPublic_FeedLinksCarryTheToken: the page is reached only by
// {slug}-{token}, so a feed link without the token is a 404 for every reader.
func TestStatusPublic_FeedLinksCarryTheToken(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	page := s.createPage()
	body := s.getPublic(h, page)

	links := regexp.MustCompile(`href="([^"]*feed\.atom)"`).FindAllStringSubmatch(body, -1)
	if len(links) != 2 {
		t.Fatalf("want the <link rel=alternate> and the footer link, got %d; body:\n%s", len(links), body)
	}
	key := page.Slug + "-" + page.PublicToken
	for _, l := range links {
		if l[1] != "/status/"+key+"/feed.atom" {
			t.Fatalf("feed link %q does not carry the page's token", l[1])
		}
		req := httptest.NewRequest(http.MethodGet, l[1], nil)
		req.SetPathValue("key", key)
		rec := httptest.NewRecorder()
		h.Atom(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", l[1], rec.Code)
		}
	}
}

// TestStatusPublic_PoweredByLinksToKissOPS: the unbranded footer names
// KissOPS and links to its site.
func TestStatusPublic_PoweredByLinksToKissOPS(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	body := s.getPublic(h, s.createPage())
	if !regexp.MustCompile(`<a href="https://kissops\.io/?"[^>]*>Powered by KissOPS</a>`).MatchString(body) {
		t.Fatalf("footer must link Powered by KissOPS to kissops.io; body:\n%s", body)
	}
}

// TestStatusPublic_StrictCSP: the anonymous status page runs no script, and
// its markup carries nothing a strict policy would block (no inline script,
// event handler or style attribute).
func TestStatusPublic_StrictCSP(t *testing.T) {
	h, s := newStatusPublicFixture(t)
	page := s.createPage()
	key := page.Slug + "-" + page.PublicToken
	for _, c := range []struct {
		path  string
		serve func(http.ResponseWriter, *http.Request)
	}{
		{"/status/" + key, h.Page},
		{"/status/" + key + "/index.json", h.JSON},
		{"/status/" + key + "/feed.atom", h.Atom},
	} {
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		req.SetPathValue("key", key)
		rec := httptest.NewRecorder()
		c.serve(rec, req)
		csp := rec.Header().Get("Content-Security-Policy")
		if csp != StatusPageCSP {
			t.Errorf("GET %s: CSP = %q, want the strict status policy", c.path, csp)
		}
		if strings.Contains(csp, "script-src") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("GET %s: CSP must allow no script: %q", c.path, csp)
		}
	}
	body := s.getPublic(h, page)
	for _, bad := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)<script`),
		regexp.MustCompile(`(?i)\son[a-z]+=`),
		regexp.MustCompile(`(?i)\sstyle=`),
		regexp.MustCompile(`(?i)<style`),
		regexp.MustCompile(`(?i)javascript:`),
	} {
		if bad.MatchString(body) {
			t.Errorf("status page markup matches %s, which the CSP blocks", bad)
		}
	}
}
