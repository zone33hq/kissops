// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/firehose"
	"github.com/zone33hq/kissops/internal/metrics"
	"github.com/zone33hq/kissops/internal/web"
)

// refusingManifest fails the test if any archive surface reaches the manifest.
// The plan gate has to refuse before the first query, not after it.
type refusingManifest struct{ t *testing.T }

func (m refusingManifest) RecordArchiveObject(context.Context, *domain.ArchiveObject) error {
	m.t.Error("RecordArchiveObject reached despite the plan refusal")
	return nil
}
func (m refusingManifest) ListArchiveObjects(context.Context, domain.ArchiveQuery) ([]domain.ArchiveObject, error) {
	m.t.Error("ListArchiveObjects reached despite the plan refusal")
	return nil, nil
}
func (m refusingManifest) LastArchiveObject(context.Context, domain.OrgID, domain.ProjectID, string) (*domain.ArchiveObject, error) {
	m.t.Error("LastArchiveObject reached despite the plan refusal")
	return nil, nil
}
func (m refusingManifest) ArchiveStats(context.Context, domain.OrgID) ([]domain.ArchiveProjectStats, error) {
	m.t.Error("ArchiveStats reached despite the plan refusal")
	return nil, nil
}
func (m refusingManifest) CountArchiveObjects(context.Context, domain.OrgID) (int64, error) {
	m.t.Error("CountArchiveObjects reached despite the plan refusal")
	return 0, nil
}

var _ domain.ArchiveManifest = refusingManifest{}

// starterArchiveDeps is a bundle whose every store refuses to be used, for
// the plan-gate tests: the only correct behaviour is to not get there.
func starterArchiveDeps(t *testing.T) *LogsArchiveDeps {
	t.Helper()
	return &LogsArchiveDeps{
		Manifest: refusingManifest{t: t},
		Resolver: archive.NewResolver(&fakeArchiveDestStore{}, nil, nil),
		Orgs:     &fakeArchiveMetaStore{org: &domain.Org{ID: "o1", Plan: "saas_starter"}},
		OpenBucket: func(domain.ArchiveDest) (domain.ObjectStore, error) {
			t.Error("OpenBucket reached despite the plan refusal")
			return nil, errors.New("unreachable")
		},
	}
}

func starterRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	ctx := auth.WithActiveOrgForTest(req.Context(), "o1")
	ctx = auth.WithUserForTest(ctx, "u1")
	return req.WithContext(ctx)
}

// TestLogsArchiveSurfaces_RefuseUnentitledPlan covers every archive route on
// the handler: a starter org must be refused before any manifest or bucket
// access, on the page partial, the download, the verify and the drawer.
func TestLogsArchiveSurfaces_RefuseUnentitledPlan(t *testing.T) {
	meta := &fakeArchiveMetaStore{org: &domain.Org{ID: "o1", Plan: "saas_starter"}}
	h := NewLogsHandler(meta, nil, nil, nil, nil).WithArchive(starterArchiveDeps(t))

	window := "project=p1&from=2026-08-14T00:00&to=2026-08-15T00:00&tz=Z"
	hour := "project=p1&category=audit&day=2026-08-14&hour=3"
	cases := []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		url  string
	}{
		{"partial", h.Archive, "/logs/archive?" + window},
		{"download", h.ArchiveObject, "/logs/archive/object?" + hour},
		{"verify", h.ArchiveVerify, "/logs/archive/verify?" + hour},
		{"context", h.ArchiveContext, "/logs/archive/context?" + hour + "&ts=2026-08-14T03:10:00Z"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c.fn(rec, starterRequest(t, c.url))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body: %s)", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "the log archive") {
				t.Fatalf("body does not name the feature: %s", rec.Body.String())
			}
		})
	}
}

// TestArchiveLogsAPI_RefusesUnentitledPlan is the JSON counterpart: a script
// must be refused the same way the page is — and a bundle wired without an org
// store cannot answer the plan question, which is a refusal rather than a pass.
func TestArchiveLogsAPI_RefusesUnentitledPlan(t *testing.T) {
	const window = "/api/v1/logs/archive?project=p1&from=2026-08-14T00:00:00Z&to=2026-08-15T00:00:00Z"

	a := NewLogsAPI(nil).WithArchive(starterArchiveDeps(t))
	rec := httptest.NewRecorder()
	a.ArchiveLogs(rec, starterRequest(t, window))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "the log archive") {
		t.Fatalf("body does not name the feature: %s", rec.Body.String())
	}

	// No org store: the gate cannot be evaluated, so the request is refused
	// before any manifest access rather than served to whatever plan asked.
	deps := starterArchiveDeps(t)
	deps.Orgs = nil
	noOrgs := NewLogsAPI(nil).WithArchive(deps)
	rec = httptest.NewRecorder()
	noOrgs.ArchiveLogs(rec, starterRequest(t, window))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "archive entitlement unavailable") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

// TestArchiveBanner: the banner fires when domain.ArchiveHealth.Stalled says
// so (by failures or by age), reports lost hours, and — the state that used
// to be dropped on the floor — says so plainly when health could not be
// computed at all, instead of rendering empty or silently healthy.
func TestArchiveBanner(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	cases := []struct {
		name string
		rows []domain.ArchiveHealth
		err  error
		want string
	}{
		{"nothing configured", nil, nil, ""},
		{"healthy", []domain.ArchiveHealth{{LastSuccessAt: at(10 * time.Minute), BehindSince: at(2 * time.Hour)}}, nil, ""},
		{"stalled by age, no error", []domain.ArchiveHealth{{BehindSince: at(29 * time.Hour)}}, nil,
			"Log archive stalled since 2026-10-04 07:00 UTC: no upload error recorded; check that the archive worker is running"},
		{"stalled by failures", []domain.ArchiveHealth{{ConsecutiveFailures: 4, LastError: "403 AccessDenied", LastSuccessAt: at(8 * time.Hour)}}, nil,
			"Log archive stalled since 2026-10-05 04:00 UTC: 403 AccessDenied"},
		{"lost", []domain.ArchiveHealth{{LostHours: 12}}, nil, "Up to 12 log hours were pruned before they were archived"},
		{"unknown", nil, errors.New("statement timeout"), "Archive status unknown: statement timeout"},
		{"unknown and stalled: the error must not hide the row state", []domain.ArchiveHealth{{ConsecutiveFailures: 4, LastError: "403 AccessDenied", LastSuccessAt: at(8 * time.Hour)}}, errors.New("statement timeout"),
			"Archive status unknown: statement timeout · Log archive stalled since 2026-10-05 04:00 UTC: 403 AccessDenied"},
	}
	for _, c := range cases {
		if got := archiveBanner(c.rows, c.err, now); got != c.want {
			t.Fatalf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// TestLogsPage_ArchiveBannerAndAuditChip drives the page: the lock chip has to
// render for audit on a plain preset window (it is a claim about the archive,
// not about the window), and a stalled destination has to show the banner.
func TestLogsPage_ArchiveBannerAndAuditChip(t *testing.T) {
	tmpls, err := web.Templates()
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	meta := &fakeLogsMetaStore{org: &domain.Org{ID: "o1", Plan: "self_hosted"}}
	h := NewLogsHandler(meta, nil, firehose.NewBuffers(10), metrics.NewRegistry(), tmpls).WithArchive(&LogsArchiveDeps{
		Manifest: stubManifest{last: &domain.ArchiveObject{HourPartition: domain.HourPartition{
			OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 13}}},
		Resolver: archive.NewResolver(&fakeArchiveDestStore{}, nil, nil),
		Policies: meta,
		Orgs:     meta,
		Health:   stubHealth{rows: []domain.ArchiveHealth{{Source: "org", ConsecutiveFailures: 5, LastError: "403 AccessDenied"}}},
	})

	rec := httptest.NewRecorder()
	// No custom window: a preset since, audit selected. Page takes the
	// project from the chrome middleware (which validates ?project= and
	// defaults scoped members), so a direct handler call has to supply it.
	req := starterRequest(t, "/logs?project=p1&category=audit&since=15m")
	req = req.WithContext(context.WithValue(req.Context(), chromeKey{}, Chrome{CurrentProjectID: "p1"}))
	h.Page(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "archived through 2026-09-10 14:00") {
		t.Error("the audit lock chip must render outside the custom window too")
	}
	if !strings.Contains(body, "Log archive stalled: 403 AccessDenied") {
		t.Error("a stalled archive must be banner-visible on /logs")
	}
	if !strings.Contains(body, `href="/settings/archive"`) {
		t.Error("the banner must link to the archive settings")
	}
}

// TestLogsPage_ArchiveHealthErrorShowsUnknownBanner: the health error used to
// be dropped, so a broken archive looked healthy. The page must still render
// and must say the state is unknown.
func TestLogsPage_ArchiveHealthErrorShowsUnknownBanner(t *testing.T) {
	tmpls, err := web.Templates()
	if err != nil {
		t.Fatal(err)
	}
	meta := &fakeLogsMetaStore{org: &domain.Org{ID: "o1", Plan: "self_hosted"}}
	h := NewLogsHandler(meta, nil, firehose.NewBuffers(10), metrics.NewRegistry(), tmpls).WithArchive(&LogsArchiveDeps{
		Manifest: stubManifest{},
		Resolver: archive.NewResolver(&fakeArchiveDestStore{}, nil, nil),
		Policies: meta,
		Orgs:     meta,
		Health:   stubHealth{err: errors.New("statement timeout")},
	})
	rec := httptest.NewRecorder()
	req := starterRequest(t, "/logs?project=p1&since=15m")
	req = req.WithContext(context.WithValue(req.Context(), chromeKey{}, Chrome{CurrentProjectID: "p1"}))
	h.Page(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Archive status unknown: statement timeout") {
		t.Fatal("a health error must show as an unknown-state banner, not disappear")
	}
}

// fakeLogsMetaStore answers the three reads /logs makes of the meta store.
type fakeLogsMetaStore struct {
	domain.MetaStore
	org *domain.Org
}

func (f *fakeLogsMetaStore) GetOrg(context.Context, domain.OrgID) (*domain.Org, error) {
	return f.org, nil
}
func (f *fakeLogsMetaStore) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return []domain.Project{{ID: "p1", Name: "demo"}}, nil
}
func (f *fakeLogsMetaStore) ListIngestTokens(context.Context, domain.OrgID, domain.ProjectID) ([]domain.IngestToken, error) {
	return nil, nil
}
func (f *fakeLogsMetaStore) GetRetentionPolicy(context.Context, domain.OrgID) (*domain.RetentionPolicy, error) {
	return nil, nil
}

// stubManifest answers only the chain-tail lookup the page makes.
type stubManifest struct {
	refusingManifest
	last *domain.ArchiveObject
}

func (s stubManifest) LastArchiveObject(context.Context, domain.OrgID, domain.ProjectID, string) (*domain.ArchiveObject, error) {
	return s.last, nil
}

type stubHealth struct {
	rows []domain.ArchiveHealth
	err  error
}

func (s stubHealth) ListArchiveHealth(context.Context, domain.OrgID) ([]domain.ArchiveHealth, error) {
	return s.rows, s.err
}

func TestParseCustomWindow(t *testing.T) {
	since, until, ok := parseCustomWindow("2026-08-14T00:00", "2026-08-16T23:00", "+02:00")
	if !ok || !since.Equal(time.Date(2026, 8, 13, 22, 0, 0, 0, time.UTC)) || !until.Equal(time.Date(2026, 8, 16, 21, 0, 0, 0, time.UTC)) {
		t.Fatalf("window: %v %v %v", since, until, ok)
	}
	if _, _, ok := parseCustomWindow("2026-08-16T00:00", "2026-08-14T00:00", "Z"); ok {
		t.Fatal("reversed window must be refused")
	}
	// parseCustomWindow no longer clamps: the hot search keeps the whole
	// range and only the archive scan is bounded, by clampArchiveWindow.
	since, until, ok = parseCustomWindow("2026-08-01T00:00", "2026-08-20T00:00", "Z")
	if !ok || !since.Equal(time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)) || !until.Equal(time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("long window kept whole: %v -> %v", since, until)
	}
}

func TestClampArchiveWindow(t *testing.T) {
	until := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC)
	if got, clamped := clampArchiveWindow(until.Add(-3*24*time.Hour), until); clamped || !got.Equal(until.Add(-3*24*time.Hour)) {
		t.Fatalf("short window untouched: %v %v", got, clamped)
	}
	if got, clamped := clampArchiveWindow(until.Add(-19*24*time.Hour), until); !clamped || !got.Equal(until.Add(-7*24*time.Hour)) {
		t.Fatalf("long window keeps the most recent 7 days: %v %v", got, clamped)
	}
}

func TestArchiveApplies(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	days := map[string]int{"audit": 30, "access": 3, "app": 7}
	if !archiveApplies("audit", now.Add(-31*24*time.Hour), days, now) {
		t.Fatal("31 days back on a 30-day category applies")
	}
	if archiveApplies("audit", now.Add(-2*24*time.Hour), days, now) {
		t.Fatal("inside hot retention does not apply")
	}
	if !archiveApplies("", now.Add(-4*24*time.Hour), days, now) {
		t.Fatal("category all uses the shortest archived retention (access, 3d)")
	}
}

func TestChainLinkOK(t *testing.T) {
	withPrev := domain.ArchiveObject{PrevSHA256: "sha-prev"}
	noPrev := domain.ArchiveObject{PrevSHA256: ""}
	matching := []domain.ArchiveObject{{SHA256: "sha-prev"}}
	mismatching := []domain.ArchiveObject{{SHA256: "sha-other"}}

	cases := []struct {
		name        string
		obj         domain.ArchiveObject
		prev        []domain.ArchiveObject
		err         error
		wantOK      bool
		wantChecked bool
	}{
		{"matching predecessor", withPrev, matching, nil, true, true},
		{"mismatching predecessor", withPrev, mismatching, nil, false, true},
		{"PrevSHA256 set, no predecessor", withPrev, nil, nil, false, true},
		{"PrevSHA256 empty, no predecessor", noPrev, nil, nil, true, true},
		{"PrevSHA256 empty, predecessor exists", noPrev, matching, nil, false, true},
		{"lookup error", withPrev, nil, errors.New("boom"), false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, checked := chainLinkOK(c.obj, c.prev, c.err)
			if ok != c.wantOK || checked != c.wantChecked {
				t.Fatalf("chainLinkOK() = (%v, %v), want (%v, %v)", ok, checked, c.wantOK, c.wantChecked)
			}
		})
	}
}

// TestLogsTemplate_ArchiveRequestIsURLEncoded pins the bug where the archive
// slot's hx-get carried the browser offset as a bare "+02:00"; the server
// decoded the plus as a space, the window failed to parse, and the slot sat
// on "Searching the archive…" forever. Every value in that URL goes through
// urlquery now.
func TestLogsTemplate_ArchiveRequestIsURLEncoded(t *testing.T) {
	tmpls, err := web.Templates()
	if err != nil {
		t.Fatal(err)
	}
	tmpl, ok := tmpls["logs_list"]
	if !ok {
		t.Fatal("logs_list template not registered")
	}
	var buf bytes.Buffer
	data := map[string]any{
		"ProjectID": "p_1", "Q": "role change & more", "Level": "", "Category": "",
		"Since": "15m", "LatestSeq": uint64(0), "Rows": nil, "Sparks": nil,
		"Custom": true, "From": "2026-09-07T00:00", "To": "2026-09-11T18:00", "Tz": "+02:00",
		"ArchiveApplies": true,
	}
	if err := tmpl.ExecuteTemplate(&buf, "content", data); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	// html/template writes the urlquery output into the attribute with "+" as
	// "&#43;", which the browser decodes back to "+" before htmx sends it.
	for _, want := range []string{"tz=%2B02%3A00", "from=2026-09-07T00%3A00", "q=role&#43;change&#43;%26&#43;more"} {
		if !strings.Contains(out, want) {
			t.Errorf("archive hx-get missing %q", want)
		}
	}
	if strings.Contains(out, "tz=+02:00") {
		t.Error("archive hx-get still carries a bare plus sign")
	}
}
