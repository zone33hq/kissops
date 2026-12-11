// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/web"
)

func parseY(t *testing.T, point string) float64 {
	t.Helper()
	i := strings.Index(point, ",")
	if i < 0 {
		t.Fatalf("malformed point %q", point)
	}
	v, err := strconv.ParseFloat(point[i+1:], 64)
	if err != nil {
		t.Fatalf("bad y in %q: %v", point, err)
	}
	return v
}

// Sparkline is a pure function over PingEvents — table-driven tests keep
// the rendering rules visible (24 bins, fail events skipped, empty → "",
// forward-fill across empty bins, max-normalized to y=2..22).
func TestBuildSparkline(t *testing.T) {
	now := time.Date(2026, 5, 18, 12, 0, 0, 0, time.UTC)

	t.Run("empty input returns empty string", func(t *testing.T) {
		if got := buildSparkline(nil, now); got != "" {
			t.Fatalf("want empty, got %q", got)
		}
	})

	t.Run("all-fail events return empty (no signal to plot)", func(t *testing.T) {
		evts := []domain.PingEvent{
			{Timestamp: now.Add(-2 * time.Hour), Status: "fail", DurationMS: 100},
			{Timestamp: now.Add(-1 * time.Hour), Status: "fail", DurationMS: 200},
		}
		if got := buildSparkline(evts, now); got != "" {
			t.Fatalf("want empty for all-fail, got %q", got)
		}
	})

	t.Run("renders 24 points with x spanning 0..80", func(t *testing.T) {
		// One ok event in every hour of the window.
		evts := make([]domain.PingEvent, 24)
		for i := 0; i < 24; i++ {
			evts[i] = domain.PingEvent{
				Timestamp:  now.Add(-time.Duration(24-i) * time.Hour).Add(30 * time.Minute),
				Status:     "ok",
				DurationMS: int64(50 + i*10),
			}
		}
		got := buildSparkline(evts, now)
		parts := strings.Split(got, " ")
		if len(parts) != 24 {
			t.Fatalf("want 24 points, got %d: %q", len(parts), got)
		}
		// First point must start at x=0.0.
		if !strings.HasPrefix(parts[0], "0.0,") {
			t.Errorf("first point should start at x=0.0, got %q", parts[0])
		}
		// Last point must end at x=80.0 (we span 0..width inclusive).
		if !strings.HasPrefix(parts[23], "80.0,") {
			t.Errorf("last point should start at x=80.0, got %q", parts[23])
		}
	})

	t.Run("higher latency maps to larger y (spike down = slower)", func(t *testing.T) {
		// Old (bin 1, 500ms) and recent (bin 23, 50ms). Back-fill puts the
		// 500ms value in bin 0 too, so parts[0] is the slow bin and parts[23]
		// is the fast bin. Slower → larger SVG y (further down the screen).
		evts := []domain.PingEvent{
			{Timestamp: now.Add(-23 * time.Hour), Status: "ok", DurationMS: 500},
			{Timestamp: now.Add(-1 * time.Hour), Status: "ok", DurationMS: 50},
		}
		got := buildSparkline(evts, now)
		parts := strings.Split(got, " ")
		if len(parts) != 24 {
			t.Fatalf("want 24 points, got %d", len(parts))
		}
		yFirst := parseY(t, parts[0])
		yLast := parseY(t, parts[23])
		if !(yFirst > yLast) {
			t.Errorf("expected slower-old y > faster-new y, got first=%v last=%v", yFirst, yLast)
		}
	})

	t.Run("back-fill seeds leading empty bins so the line has no cliff", func(t *testing.T) {
		// Two events: one at -23h (bin 1) and one at -1h (bin 23). Same
		// latency so the entire line should be flat — including bin 0,
		// which gets back-filled from bin 1.
		evts := []domain.PingEvent{
			{Timestamp: now.Add(-23 * time.Hour), Status: "ok", DurationMS: 100},
			{Timestamp: now.Add(-1 * time.Hour), Status: "ok", DurationMS: 100},
		}
		got := buildSparkline(evts, now)
		parts := strings.Split(got, " ")
		yFirst := parseY(t, parts[0])
		yMid := parseY(t, parts[12])
		yLast := parseY(t, parts[23])
		if yFirst != yMid || yMid != yLast {
			t.Errorf("flat data should yield flat line; first=%v mid=%v last=%v", yFirst, yMid, yLast)
		}
	})
}

// monitorsFixture wraps a real in-memory SQLite store + real parsed
// templates, the same pattern channelsFixture uses: the generic-kind form is
// built from the probes registry straight into monitors_list.html, so a
// synthetic stub template would test nothing.
type monitorsFixture struct {
	t         *testing.T
	ctx       context.Context
	meta      *sqlstore.MetaStore
	events    *sqlstore.EventStore
	orgID     domain.OrgID
	ProjectID string
}

func newMonitorsFixture(t *testing.T) (*MonitorsHandler, *monitorsFixture) {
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
	h := NewMonitorsHandler(meta, events, status, tmpl)
	s := &monitorsFixture{t: t, ctx: ctx, meta: meta, events: events, orgID: orgID, ProjectID: string(proj.ID)}
	return h, s
}

// authedCtx also stamps a Chrome value with CurrentProjectID set, the way
// ChromeMiddleware would for a request under /monitors?project=acme — both
// the existing HTTP/cron forms and the new generic-kind forms only render
// inside {{if .CurrentProjectID}}.
func (s *monitorsFixture) authedCtx() context.Context {
	ctx := auth.WithUserForTest(s.ctx, domain.UserID("u_admin"))
	ctx = auth.WithActiveOrgForTest(ctx, s.orgID)
	ch := Chrome{CurrentProjectID: domain.ProjectID(s.ProjectID)}
	return context.WithValue(ctx, chromeKey{}, ch)
}

// Get dispatches a GET to MonitorsHandler.List.
func (s *monitorsFixture) Get(h *MonitorsHandler, target string) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(s.authedCtx())
	rec := httptest.NewRecorder()
	h.List(rec, req)
	return rec
}

// PostForm submits target as an HTML form POST through MonitorsHandler.Create.
func (s *monitorsFixture) PostForm(h *MonitorsHandler, target string, form url.Values) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(s.authedCtx())
	rec := httptest.NewRecorder()
	h.Create(rec, req)
	return rec
}

// OnlyMonitor fetches the fixture org's monitors and fails unless exactly
// one exists, returning it for assertions.
func (s *monitorsFixture) OnlyMonitor(t *testing.T) domain.PingMonitor {
	t.Helper()
	list, err := s.meta.ListPingMonitors(s.ctx, s.orgID)
	if err != nil {
		t.Fatalf("list monitors: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("want 1 monitor, got %d: %+v", len(list), list)
	}
	return list[0]
}

// TestMonitors_GenericKindFormAndCreate verifies the tcp kind (registered by
// internal/probes) gets a form on the Monitors page built straight from its
// Fields, that submitting it stores the config under the kind's own field
// keys, and that a Validate failure 400s with the kind's own message rendered
// where the HTML form's other validation errors go today.
func TestMonitors_GenericKindFormAndCreate(t *testing.T) {
	h, s := newMonitorsFixture(t)
	page := s.Get(h, "/monitors").Body.String()
	if !strings.Contains(page, `name="cfg_host"`) || !strings.Contains(page, `value="tcp"`) {
		t.Fatal("tcp form not rendered from the registry")
	}

	s.PostForm(h, "/monitors", url.Values{"kind": {"tcp"}, "name": {"db"}, "project_id": {s.ProjectID},
		"cfg_host": {"db.internal:5432"}, "expected_every_seconds": {"60"}})
	m := s.OnlyMonitor(t)
	if m.Kind != "tcp" || m.Config["host"] != "db.internal:5432" {
		t.Fatalf("monitor = %+v", m)
	}

	rec := s.PostForm(h, "/monitors", url.Values{"kind": {"tcp"}, "name": {"bad"}, "project_id": {s.ProjectID}, "cfg_host": {"no-port"}})
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "host:port") {
		t.Fatalf("validation not surfaced: %d %s", rec.Code, rec.Body.String())
	}
}

// stripTitleAttrs removes every title="..." attribute from an HTML body, so a
// test can assert a number appears in the rendered text itself rather than
// only reachable by hovering — "it's in the tooltip" is the regression the
// 2026-10-07 uptime UI revamp exists to prevent.
func stripTitleAttrs(body string) string {
	re := regexp.MustCompile(`title="[^"]*"`)
	return re.ReplaceAllString(body, "")
}

// seedUptimeMonitor inserts a ready-to-probe uptime monitor directly (bypassing
// the Create handler, like TestMonitors_UptimeBadMethodRejectedAtCreateAndSurfacedOnList
// does) so tests can control CreatedAt and other fields precisely.
func (s *monitorsFixture) seedUptimeMonitor(t *testing.T, id, name string, createdAt time.Time) domain.PingMonitor {
	t.Helper()
	m := domain.PingMonitor{
		ID: domain.PingMonitorID(id), OrgID: s.orgID, ProjectID: domain.ProjectID(s.ProjectID),
		Name: name, Kind: "uptime", Token: "tok_" + id,
		URL: "https://" + id + ".example.com", Method: "GET",
		ExpectedEvery: 60 * time.Second, GraceWindow: 30 * time.Second,
		ExpectedStatus: 200, TimeoutSeconds: 10, CreatedAt: createdAt,
	}
	if err := s.meta.UpsertPingMonitor(s.ctx, &m); err != nil {
		t.Fatalf("seed uptime monitor %s: %v", id, err)
	}
	return m
}

// seedPing records one raw ping event (and folds it into the daily rollup)
// for a monitor, at a given age before `now`.
func (s *monitorsFixture) seedPing(t *testing.T, monID domain.PingMonitorID, now time.Time, ago time.Duration, status string, durationMS int64) {
	t.Helper()
	ev := &domain.PingEvent{
		OrgID: s.orgID, MonitorID: monID, Timestamp: now.Add(-ago),
		Status: status, DurationMS: durationMS,
	}
	if status == "fail" {
		ev.Detail = "connection refused"
	}
	if err := s.events.RecordPing(s.ctx, ev); err != nil {
		t.Fatalf("seed ping (monitor=%s ago=%s status=%s): %v", monID, ago, status, err)
	}
}

// TestMonitorsList_SortedWorstFirst is D4's sort requirement: a down monitor
// created first must still sort above an ok monitor created later. The
// store's own ListPingMonitors orders by created_at DESC, so without the
// List handler's own sort the ok monitor (newer) would render first —
// exactly the "scanned at 3am" bug D4 exists to fix.
func TestMonitorsList_SortedWorstFirst(t *testing.T) {
	h, s := newMonitorsFixture(t)
	now := time.Now().UTC()

	down := s.seedUptimeMonitor(t, "mon_down", "aa-down", now.Add(-time.Hour)) // created FIRST
	ok := s.seedUptimeMonitor(t, "mon_ok", "zz-ok", now)                       // created LAST
	s.seedPing(t, down.ID, now, time.Minute, "fail", 0)
	s.seedPing(t, ok.ID, now, time.Minute, "ok", 50)

	body := s.Get(h, "/monitors?project="+s.ProjectID).Body.String()
	iDown := strings.Index(body, "aa-down")
	iOK := strings.Index(body, "zz-ok")
	if iDown < 0 || iOK < 0 {
		t.Fatalf("both monitor names must render; body:\n%s", body)
	}
	if iDown > iOK {
		t.Fatalf("down monitor (created first) must sort above ok monitor (created later): down@%d ok@%d", iDown, iOK)
	}
}

// TestMonitorsList_P95FromRaw24hEventsRendersInBody covers D4's p95 column:
// computed from the raw 24h ping events already fetched for the sparkline —
// exact, not a bucket upper bound — and rendered in the page body, not only
// in a title= tooltip.
func TestMonitorsList_P95FromRaw24hEventsRendersInBody(t *testing.T) {
	h, s := newMonitorsFixture(t)
	now := time.Now().UTC()
	mon := s.seedUptimeMonitor(t, "mon_p95", "api", now.Add(-2*time.Hour))

	// 18 probes at 100ms, one at 1000ms (n=19): nearest-rank p95 of 19 lands
	// exactly on the last (worst) sample, which no latency bucket
	// (≤250/≤500/...) could report as anything but "≤1000ms".
	for i := 0; i < 18; i++ {
		s.seedPing(t, mon.ID, now, time.Duration(18-i)*time.Minute, "ok", 100)
	}
	s.seedPing(t, mon.ID, now, time.Minute, "ok", 1000)

	resp := s.Get(h, "/monitors?project="+s.ProjectID)
	body := resp.Body.String()
	stripped := stripTitleAttrs(body)
	if !strings.Contains(stripped, "p95 1000 ms") {
		t.Fatalf("p95 not rendered in body (outside title=); body:\n%s", body)
	}
}

// TestMonitorsList_StateDurationNotRawTimestamp covers D4: the status column
// shows how long the row has held its current state ("down 14m"), not "Xs
// ago (fail)". Computed from the same 24h events already fetched for the
// sparkline — no new query.
func TestMonitorsList_StateDurationNotRawTimestamp(t *testing.T) {
	h, s := newMonitorsFixture(t)
	now := time.Now().UTC()
	mon := s.seedUptimeMonitor(t, "mon_dur", "api-down", now.Add(-time.Hour))

	s.seedPing(t, mon.ID, now, 20*time.Minute, "ok", 50)
	s.seedPing(t, mon.ID, now, 14*time.Minute, "fail", 0)
	s.seedPing(t, mon.ID, now, 9*time.Minute, "fail", 0)
	s.seedPing(t, mon.ID, now, time.Minute, "fail", 0)

	body := s.Get(h, "/monitors?project="+s.ProjectID).Body.String()
	if !strings.Contains(body, "down 14m") {
		t.Fatalf("want duration-in-state 'down 14m' in body; body:\n%s", body)
	}
	if strings.Contains(stripTitleAttrs(body), "ago (fail)") {
		t.Fatalf("old 'ago (fail)' phrasing must be gone from the body; body:\n%s", body)
	}
}

// TestMonitorsList_UnmeasuredStateNotOK is D5: a monitor whose recent samples
// are all "unknown" (our own probe failed — shutdown, blocked egress) must
// read as its own state, not "ok".
func TestMonitorsList_UnmeasuredStateNotOK(t *testing.T) {
	h, s := newMonitorsFixture(t)
	now := time.Now().UTC()
	mon := s.seedUptimeMonitor(t, "mon_unk", "egress-blocked", now.Add(-time.Hour))

	s.seedPing(t, mon.ID, now, 20*time.Minute, "unknown", 0)
	s.seedPing(t, mon.ID, now, 10*time.Minute, "unknown", 0)
	s.seedPing(t, mon.ID, now, time.Minute, "unknown", 0)

	body := s.Get(h, "/monitors?project="+s.ProjectID).Body.String()
	if !strings.Contains(body, "unmeasured 20m") {
		t.Fatalf("want '● unmeasured 20m' in body; body:\n%s", body)
	}
	if strings.Contains(body, "&#9679; ok") {
		t.Fatalf("unmeasured monitor must not render as ok; body:\n%s", body)
	}
}

// TestMonitors_UptimeBadMethodRejectedAtCreateAndSurfacedOnList covers item 4
// of the final review: httpKind.Fields() declares method as a select of
// GET/HEAD/POST, but the HTML Create handler used to store whatever the
// request sent, and the runner's Tick then skipped the row forever with no
// explanation anywhere in the UI. A raw POST with a bad method must 400 at
// create time; a row that already carries one (seeded directly, bypassing
// Create — an old row, or one written before this check existed) must show
// the kind's own Validate message, in amber, in the Target cell — the same
// treatment "kind unavailable" gets.
func TestMonitors_UptimeBadMethodRejectedAtCreateAndSurfacedOnList(t *testing.T) {
	h, s := newMonitorsFixture(t)

	rec := s.PostForm(h, "/monitors", url.Values{"kind": {"uptime"}, "name": {"bad"}, "project_id": {s.ProjectID},
		"url": {"https://x.example.com"}, "method": {"PUT"}})
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Method must be one of GET, HEAD, POST") {
		t.Fatalf("bad method not rejected at create: %d %s", rec.Code, rec.Body.String())
	}
	if list, _ := s.meta.ListPingMonitors(s.ctx, s.orgID); len(list) != 0 {
		t.Fatalf("monitor should not have been created: %+v", list)
	}

	// Seed a row directly — past the create-time check, the way an old row
	// (written before it existed, or through kissops-cli apply's own path) could
	// still carry a method the runner refuses.
	bad := domain.PingMonitor{
		ID: "mon_bad", OrgID: s.orgID, ProjectID: domain.ProjectID(s.ProjectID),
		Name: "legacy", Kind: "uptime", Token: "tok_bad",
		URL: "https://x.example.com", Method: "PUT", ExpectedStatus: 200, TimeoutSeconds: 10,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.meta.UpsertPingMonitor(s.ctx, &bad); err != nil {
		t.Fatalf("seed bad row: %v", err)
	}
	page := s.Get(h, "/monitors").Body.String()
	if !strings.Contains(page, "Method must be one of GET, HEAD, POST") {
		t.Fatalf("List does not surface the stored row's Validate failure; body:\n%s", page)
	}
	if !strings.Contains(page, "text-amber-400") {
		t.Fatalf("Validate failure not rendered in amber; body:\n%s", page)
	}
}
