// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// fakeHomeMeta is a no-op HomeMetaStore for tests. Returns whatever Projects
// is set to; everything else returns empty / nil so the warroom card funcs
// degrade to "setup" cards and don't blow up.
type fakeHomeMeta struct {
	Projects []domain.Project
}

func (f *fakeHomeMeta) ListProjects(_ context.Context, _ domain.OrgID) ([]domain.Project, error) {
	return f.Projects, nil
}
func (f *fakeHomeMeta) GetProject(_ context.Context, _ domain.OrgID, id domain.ProjectID) (*domain.Project, error) {
	for i := range f.Projects {
		if f.Projects[i].ID == id {
			return &f.Projects[i], nil
		}
	}
	return nil, domain.ErrNotFound
}
func (f *fakeHomeMeta) ListPingMonitorsForProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.PingMonitor, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListAlerts(_ context.Context, _ domain.OrgID, _ string, _ int, _ int) ([]domain.Alert, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListAlertsForProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ string, _ int, _ int) ([]domain.Alert, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListNotificationChannels(_ context.Context, _ domain.OrgID) ([]domain.NotificationChannel, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListRoutingKeys(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.RoutingKey, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListIngestTokens(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.IngestToken, error) {
	return nil, nil
}
func (f *fakeHomeMeta) GetDefaultEscalationPolicy(_ context.Context, _ domain.OrgID) (*domain.EscalationPolicy, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListHosts(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.Host, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListLinkedHostsForProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.Host, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListRotations(_ context.Context, _ domain.OrgID) ([]domain.Rotation, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ResolveOnCall(_ context.Context, _ domain.OrgID, _ domain.RotationID, _ int, _ time.Time) (*domain.UserID, error) {
	return nil, nil
}
func (f *fakeHomeMeta) ListActiveOverrides(_ context.Context, _ domain.OrgID, _ domain.RotationID, _ time.Time) ([]domain.RotationOverride, error) {
	return nil, nil
}
func (f *fakeHomeMeta) GetUserByID(_ context.Context, _ domain.UserID) (*domain.User, error) {
	return nil, nil
}
func (f *fakeHomeMeta) SnoozeProject(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ time.Time) error {
	return nil
}

type fakeHomeEvents struct{}

func (fakeHomeEvents) ListErrorGroups(_ context.Context, _ domain.ErrorGroupQuery) ([]domain.ErrorGroup, error) {
	return nil, nil
}
func (fakeHomeEvents) CountErrorsInWindow(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _, _ time.Time) (int64, error) {
	return 0, nil
}
func (fakeHomeEvents) LastEventBeforePerGroup(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ []string, _ time.Time) (map[string]time.Time, error) {
	return nil, nil
}
func (fakeHomeEvents) SearchLogs(_ context.Context, _ domain.LogQuery) ([]domain.LogEvent, error) {
	return nil, nil
}
func (fakeHomeEvents) CountLogsInWindow(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _, _ time.Time) (int64, error) {
	return 0, nil
}
func (fakeHomeEvents) LastPing(_ context.Context, _ domain.OrgID, _ domain.PingMonitorID) (*domain.PingEvent, error) {
	return nil, nil
}
func (fakeHomeEvents) ListLatestVitals(_ context.Context, _ domain.OrgID, _ domain.ProjectID) ([]domain.HostVitalsLatest, error) {
	return nil, nil
}
func (fakeHomeEvents) ListLatestVitalsForAgents(_ context.Context, _ domain.OrgID, _ []string) ([]domain.HostVitalsLatest, error) {
	return nil, nil
}
func (fakeHomeEvents) LatestHardwarePerHost(_ context.Context, _ domain.OrgID, _ domain.ProjectID) (map[string]*domain.HardwareCheck, error) {
	return nil, nil
}
func (fakeHomeEvents) ListProjectReleases(_ context.Context, _ domain.OrgID, _ domain.ProjectID, _ time.Time, _ int) ([]domain.ProjectRelease, error) {
	return nil, nil
}

const (
	homeTpl       = `{{define "base"}}<!doctype html>{{template "content" .}}{{end}}` + `{{define "content"}}HOME GRID:{{range .Summaries}}|{{.Project.Slug}}={{.StatusLabel}}{{end}}{{end}}`
	onboardingTpl = `{{define "base"}}<!doctype html>{{template "content" .}}{{end}}` + `{{define "content"}}ONBOARDING_HERO{{end}}`
)

func newHomeHandler(meta HomeMetaStore) *HomeHandler {
	tmpls := map[string]*template.Template{
		"home":            template.Must(template.New("home").Parse(homeTpl)),
		"home_onboarding": template.Must(template.New("home_onboarding").Parse(onboardingTpl)),
	}
	wh := NewWarroomHandler(meta, fakeHomeEvents{}, tmpls)
	return NewHomeHandler(meta, fakeHomeEvents{}, wh, tmpls)
}

func authedReq(orgID domain.OrgID) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := auth.WithActiveOrgForTest(req.Context(), orgID)
	return req.WithContext(ctx)
}

func TestHomeHandler_Index_EmptyOrgRendersOnboarding(t *testing.T) {
	h := newHomeHandler(&fakeHomeMeta{Projects: nil})
	w := httptest.NewRecorder()
	h.Index(w, authedReq("o1"))

	body := w.Body.String()
	if !strings.Contains(body, "ONBOARDING_HERO") {
		t.Fatalf("expected onboarding template, got: %s", body)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestHomeHandler_Index_RendersGrid(t *testing.T) {
	h := newHomeHandler(&fakeHomeMeta{Projects: []domain.Project{
		{ID: "p1", OrgID: "o1", Slug: "acme", Name: "Acme"},
		{ID: "p2", OrgID: "o1", Slug: "demo", Name: "Demo"},
	}})
	w := httptest.NewRecorder()
	h.Index(w, authedReq("o1"))

	body := w.Body.String()
	for _, want := range []string{"HOME GRID", "acme=SETUP", "demo=SETUP"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in body, got: %s", want, body)
		}
	}
}

func TestRollupCardStatus(t *testing.T) {
	cases := []struct {
		name  string
		cards []Card
		kind  string
		label string
	}{
		{"all ok", []Card{{BadgeKind: "ok"}, {BadgeKind: "ok"}}, "ok", "OK"},
		{"any setup -> setup", []Card{{BadgeKind: "ok"}, {BadgeKind: "setup"}}, "setup", "SETUP"},
		{"any warn beats setup", []Card{{BadgeKind: "warn"}, {BadgeKind: "setup"}}, "warn", "WARN"},
		{"any crit beats all", []Card{{BadgeKind: "crit"}, {BadgeKind: "warn"}, {BadgeKind: "setup"}, {BadgeKind: "ok"}}, "crit", "DOWN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, l := rollupCardStatus(tc.cards)
			if k != tc.kind || l != tc.label {
				t.Fatalf("got (%s,%s), want (%s,%s)", k, l, tc.kind, tc.label)
			}
		})
	}
}

func (f *fakeHomeMeta) ListProjectHosts(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (domain.ProjectHostView, error) {
	hosts, err := f.ListHosts(ctx, orgID, projectID)
	return domain.ProjectHostView{Hosts: hosts, LinkedIDs: map[string]bool{}}, err
}
