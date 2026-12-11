// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/web"
)

type fakeProjectLister struct{ projects []domain.Project }

func (f *fakeProjectLister) ListProjects(_ context.Context, orgID domain.OrgID) ([]domain.Project, error) {
	out := make([]domain.Project, 0, len(f.projects))
	for _, p := range f.projects {
		if p.OrgID == orgID {
			out = append(out, p)
		}
	}
	return out, nil
}

type fakeTxStore struct {
	out []domain.EndpointStat
	// captured records the most recent query so tests can assert sort/window plumbing.
	captured domain.EndpointStatQuery
}

func (f *fakeTxStore) IngestTransaction(context.Context, *domain.TransactionEvent) error { return nil }
func (f *fakeTxStore) ListEndpointStats(_ context.Context, q domain.EndpointStatQuery) ([]domain.EndpointStat, error) {
	f.captured = q
	return f.out, nil
}
func (f *fakeTxStore) RollupTransactionsBefore(context.Context, time.Time) error { return nil }

func TestEndpoints_List_RendersTableAndDelta(t *testing.T) {
	tmpls, err := web.Templates()
	if err != nil {
		t.Fatalf("templates: %v", err)
	}
	projects := &fakeProjectLister{projects: []domain.Project{
		{ID: "p_1", OrgID: "org_1", Slug: "web", Name: "web"},
	}}
	txs := &fakeTxStore{out: []domain.EndpointStat{
		{Name: "GET /users/:id", Method: "GET", Hits: 100, AvgMs: 240, ErrorRate: 0.02, PrevAvgMs: 200, HasPrev: true},
		{Name: "POST /orders", Method: "POST", Hits: 50, AvgMs: 90, ErrorRate: 0, PrevAvgMs: 100, HasPrev: true},
		{Name: "GET /health", Method: "GET", Hits: 5, AvgMs: 1, ErrorRate: 0, HasPrev: false},
	}}

	h := NewEndpointsHandler(projects, txs, tmpls)
	req := httptest.NewRequest(http.MethodGet, "/endpoints", nil).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	h.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()

	// Default project picked.
	if txs.captured.ProjectID != "p_1" {
		t.Fatalf("expected default project p_1, got %q", txs.captured.ProjectID)
	}
	// Default sort.
	if txs.captured.SortBy != "hits" || !txs.captured.SortDesc {
		t.Fatalf("default sort = %q desc=%v, want hits desc", txs.captured.SortBy, txs.captured.SortDesc)
	}
	// Prev window is the 24h ending 7d ago.
	if d := txs.captured.WindowEnd.Sub(txs.captured.PrevEnd); d < 6*24*time.Hour+23*time.Hour || d > 7*24*time.Hour+time.Hour {
		t.Fatalf("prev window offset wrong: WindowEnd=%v PrevEnd=%v diff=%v", txs.captured.WindowEnd, txs.captured.PrevEnd, d)
	}

	// Rows rendered.
	for _, want := range []string{"GET /users/:id", "POST /orders", "GET /health"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing route %q", want)
		}
	}

	// Delta column: +20.0% (240 vs 200) tagged rose; -10.0% (90 vs 100) tagged emerald; — for no-prev.
	if !strings.Contains(body, "+20.0%") {
		t.Errorf("expected +20.0%% delta for /users/:id, got body: %s", body)
	}
	if !strings.Contains(body, "-10.0%") {
		t.Errorf("expected -10.0%% delta for /orders, got body: %s", body)
	}
	if !strings.Contains(body, "text-rose-400") {
		t.Errorf("expected rose color class somewhere (slow regression)")
	}
	if !strings.Contains(body, "text-emerald-400") {
		t.Errorf("expected emerald color class somewhere (faster than 7d ago)")
	}
}

func TestEndpoints_List_RespectsSortQueryParams(t *testing.T) {
	tmpls, _ := web.Templates()
	projects := &fakeProjectLister{projects: []domain.Project{{ID: "p_1", OrgID: "org_1"}}}
	txs := &fakeTxStore{}

	h := NewEndpointsHandler(projects, txs, tmpls)
	req := httptest.NewRequest(http.MethodGet, "/endpoints?sort=avg_ms&dir=asc&project=p_1", nil).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	h.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if txs.captured.SortBy != "avg_ms" || txs.captured.SortDesc {
		t.Fatalf("sort = %q desc=%v, want avg_ms asc", txs.captured.SortBy, txs.captured.SortDesc)
	}
}

func TestEndpoints_List_NoProjectsShowsEmptyState(t *testing.T) {
	tmpls, _ := web.Templates()
	h := NewEndpointsHandler(&fakeProjectLister{}, &fakeTxStore{}, tmpls)
	req := httptest.NewRequest(http.MethodGet, "/endpoints", nil).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	h.List(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Create a project") {
		t.Errorf("expected empty-state copy, got: %s", rec.Body.String())
	}
}

func (f *fakeTxStore) RollupTransactionsBetween(context.Context, time.Time, time.Time) error {
	return nil
}

func (f *fakeTxStore) IngestTransactionBatch(context.Context, []*domain.TransactionEvent) error {
	return nil
}
