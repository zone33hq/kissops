// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/web"
)

func testTemplates(t *testing.T) map[string]*template.Template {
	t.Helper()
	tmpl, err := web.Templates()
	if err != nil {
		t.Fatalf("web.Templates: %v", err)
	}
	return tmpl
}

type fakeUsageStore struct {
	timings map[domain.OrgID][]domain.RouteTimingRow
	profile *domain.StorageProfile

	// calledOrgID records the org the handler actually asked for, so tests can
	// verify the scoping call directly instead of only inferring it from an
	// absence in the rendered body.
	calledOrgID domain.OrgID
}

func (f *fakeUsageStore) ListRouteTimings(_ context.Context, org domain.OrgID, _, _ time.Time) ([]domain.RouteTimingRow, error) {
	f.calledOrgID = org
	return f.timings[org], nil
}

func (f *fakeUsageStore) GetRetentionPolicy(_ context.Context, org domain.OrgID) (*domain.RetentionPolicy, error) {
	p := domain.DefaultSelfHosted(org, time.Now())
	return &p, nil
}

func (f *fakeUsageStore) LatestStorageProfile(context.Context) (*domain.StorageProfile, error) {
	return f.profile, nil
}

func newUsageFixture() *fakeUsageStore {
	r1 := domain.RouteTimingRow{OrgID: "org_1", Route: "GET /errors", SampleCount: 4, SumMS: 40, MaxMS: 20}
	r1.Buckets[3] = 4
	r2 := domain.RouteTimingRow{OrgID: "org_2", Route: "GET /errors", SampleCount: 9, SumMS: 900, MaxMS: 300}
	r2.Buckets[6] = 9
	return &fakeUsageStore{
		timings: map[domain.OrgID][]domain.RouteTimingRow{"org_1": {r1}, "org_2": {r2}},
		profile: &domain.StorageProfile{
			Engine:     "sqlite",
			CapturedAt: time.Now().UTC(),
			Tables: []domain.TableProfile{
				{Table: "error_events", RowCount: 100, DataBytes: 4096, IndexBytes: 1024},
			},
			TotalBytes:       1048576,
			ReclaimableBytes: 524288,
		},
	}
}

func TestUsageSaaSScopeHidesGlobalFigures(t *testing.T) {
	store := newUsageFixture()
	h := NewUsageHandler(store, testTemplates(t), ScopeSaaS)

	req := httptest.NewRequest("GET", "/usage", nil)
	req = req.WithContext(auth.WithActiveOrgForTest(req.Context(), "org_1"))
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	// Verify the scoping call directly: the handler must ask the store for
	// org_1's own rows, not "" and not org_2's.
	if store.calledOrgID != "org_1" {
		t.Errorf("ListRouteTimings called with org %q, want org_1", store.calledOrgID)
	}

	// Positive: org_1's own timings actually render (SampleCount 4, p50/p95
	// both land in the 50ms bucket per the fixture). A handler that renders
	// nobody's data would pass every "hides X" assertion below vacuously —
	// this is what rules that out.
	// Matched as ">value<" rather than "<td>value</td>": the cells carry
	// Tailwind classes, so any assertion that hard-codes a bare <td> silently
	// stops matching the moment the page is styled — and a negative assertion
	// written that way passes forever while guarding nothing.
	// Retention is per org and static: shown even when storage figures are not.
	if !strings.Contains(body, "How long data is kept") || !strings.Contains(body, "app 7 days · access 3 days · audit 30 days") {
		t.Error("SaaS scope must still show the retention section with the org's days")
	}
	if !strings.Contains(body, ">4<") {
		t.Error("SaaS scope did not render org_1's own sample count (4)")
	}
	if !strings.Contains(body, ">50<") {
		t.Error("SaaS scope did not render org_1's own p50/p95 latency (50)")
	}

	// This is the assertion that matters: a leak here is a data breach, not a
	// wrong number.
	if strings.Contains(body, "Reclaimable") || strings.Contains(body, ">1.0 MB<") {
		t.Error("SaaS scope leaked global storage figures")
	}
	// No figure derived from the instance-wide dbstat profile may appear,
	// including re-bucketed by surface: 100/4096/1024 are the fixture's raw
	// RowCount/DataBytes/IndexBytes for error_events, 5120 is their sum
	// (DataBytes+IndexBytes) as the per-surface Size column would show it.
	// Byte figures are matched in their rendered form, since the page passes
	// them through humanBytes (4096 -> "4.1 kB").
	//
	// Matched as ">value<" rather than "<td>value</td>": the cells carry
	// Tailwind classes now, so the <td> form would never match and every
	// assertion in this loop would pass vacuously. The delimiters still matter
	// for the row count — base.html's chrome classes contain "100"
	// (text-slate-100), so a bare substring would false-positive.
	for _, leaked := range []string{">4.1 kB<", ">1.0 kB<", ">5.1 kB<", ">100<"} {
		if strings.Contains(body, leaked) {
			t.Errorf("SaaS scope leaked profile-derived figure %q", leaked)
		}
	}
	if strings.Contains(body, "org_2") {
		t.Error("SaaS scope leaked another org's identity")
	}
}

func TestUsageSelfHostedShowsGlobalFigures(t *testing.T) {
	h := NewUsageHandler(newUsageFixture(), testTemplates(t), ScopeSelfHosted)

	req := httptest.NewRequest("GET", "/usage", nil)
	req = req.WithContext(auth.WithActiveOrgForTest(req.Context(), "org_1"))
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Reclaimable") {
		t.Error("self-hosted scope should show global reclaimable figure")
	}
}

// TestBuildSurfaceRowsSaaSOmitsBytesAtDataLayer verifies the gate lives in
// buildSurfaceRows itself, not only in the template's {{if}}: the end-to-end
// HTML test above can't tell "the data layer never carries these figures"
// apart from "the template happens to hide a populated struct field" — both
// render identical HTML as long as the template guard stays intact. This
// checks the Go values directly so a future template edit that drops its own
// {{if}} guard can't silently turn a hidden figure into a rendered one.
func TestBuildSurfaceRowsSaaSOmitsBytesAtDataLayer(t *testing.T) {
	profile := &domain.StorageProfile{
		Tables: []domain.TableProfile{
			{Table: "error_events", RowCount: 100, DataBytes: 4096, IndexBytes: 1024},
		},
	}
	timings := []domain.RouteTimingRow{
		{OrgID: "org_1", Route: "GET /errors", SampleCount: 4, SumMS: 40, MaxMS: 20},
	}

	rows := buildSurfaceRows(profile, timings, false /* showGlobal */)
	for _, row := range rows {
		if row.RowCount != 0 || row.DataBytes != 0 || row.IndexBytes != 0 || row.TotalBytes != 0 {
			t.Fatalf("surface %q carries byte/row figures with showGlobal=false: %+v", row.Name, row)
		}
	}

	// Sanity check the fixture actually has non-trivial data to withhold, and
	// that the timing columns still come through unaffected by the gate.
	rowsGlobal := buildSurfaceRows(profile, timings, true /* showGlobal */)
	var sawBytes, sawSamples bool
	for i, row := range rowsGlobal {
		if row.DataBytes != 0 {
			sawBytes = true
		}
		if row.SampleCount != 0 {
			sawSamples = true
			if rows[i].SampleCount != row.SampleCount {
				t.Errorf("surface %q SampleCount differs by scope: SaaS=%d self-hosted=%d, want equal", row.Name, rows[i].SampleCount, row.SampleCount)
			}
		}
	}
	if !sawBytes {
		t.Fatal("fixture produced no non-zero DataBytes with showGlobal=true; test is not exercising the gate")
	}
	if !sawSamples {
		t.Fatal("fixture produced no non-zero SampleCount; test is not exercising the timing columns")
	}
}

// TestUsageRendersWithoutSnapshot guards the empty-state rendering bug found
// in the final whole-branch review: the global storage block was gated on
// .ShowGlobal alone, not .ShowGlobal && .HasSnapshot. With no snapshot yet
// (self-hosted scope, so ShowGlobal is true) that rendered
// "Total <strong></strong> bytes · Reclaimable <strong></strong> bytes (%)"
// directly beneath the "No storage snapshot yet" message — html/template
// prints a missing map key as an empty string rather than failing, so the
// broken figures rendered silently instead of erroring.
func TestUsageRendersWithoutSnapshot(t *testing.T) {
	store := newUsageFixture()
	store.profile = nil
	h := NewUsageHandler(store, testTemplates(t), ScopeSelfHosted)

	req := httptest.NewRequest("GET", "/usage", nil)
	req = req.WithContext(auth.WithActiveOrgForTest(req.Context(), "org_1"))
	rec := httptest.NewRecorder()
	h.Show(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200 with no snapshot yet", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "No measurement yet") {
		t.Error("missing the empty-state message")
	}
	if strings.Contains(body, "Reclaimable") {
		t.Error("rendered global-storage figures with no snapshot")
	}
	if strings.Contains(body, "Every table") {
		t.Error("rendered the all-tables section with no snapshot")
	}
}

// The retention section renders the org's own days, and every catalog table
// appears exactly once.
func TestUsageShowsRetentionInBothScopes(t *testing.T) {
	{
		p := domain.DefaultSelfHosted("o1", time.Now())
		groups, config := buildRetentionGroups(&p)
		seen := map[string]bool{}
		for _, g := range groups {
			for _, r := range g.Rows {
				seen[r.Table] = true
				if r.Table == "error_events" && r.Kept != "14 days" {
					t.Errorf("error_events kept %q, want the policy's 14 days", r.Kept)
				}
				if r.Table == "logs" && r.Kept != "app 7 days · access 3 days · audit 30 days" {
					t.Errorf("logs kept %q", r.Kept)
				}
			}
		}
		for _, c := range config {
			seen[c] = true
		}
		if len(seen) != len(domain.RetentionCatalog) {
			t.Errorf("rendered %d tables, catalog has %d", len(seen), len(domain.RetentionCatalog))
		}
	}
}

// In SaaS scope the global figures are operator-only (D12): an instance admin
// gets the same page a self-hosted owner does, a customer still gets none.
func TestUsageSaaSShowsGlobalFiguresToInstanceOperators(t *testing.T) {
	for _, tc := range []struct {
		email string
		want  bool
	}{
		{"ops@kissops.example", true},
		{"OPS@kissops.example ", true},
		{"customer@acme.example", false},
		{"", false},
	} {
		h := NewUsageHandler(newUsageFixture(), testTemplates(t), ScopeSaaS).
			WithOperators([]string{"ops@kissops.example"})
		req := httptest.NewRequest("GET", "/usage", nil)
		ctx := auth.WithActiveOrgForTest(req.Context(), "org_1")
		ctx = auth.WithUserEmailForTest(ctx, tc.email)
		rec := httptest.NewRecorder()
		h.Show(rec, req.WithContext(ctx))
		body := rec.Body.String()
		if got := strings.Contains(body, "Reclaimable") && strings.Contains(body, "Every table"); got != tc.want {
			t.Errorf("%q: global figures shown = %v, want %v", tc.email, got, tc.want)
		}
	}
}
