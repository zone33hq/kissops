// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/debugbar"
	"github.com/zone33hq/kissops/internal/domain"
)

func debugCtx(role, source string) context.Context {
	ctx := auth.WithUserForTest(context.Background(), "user_1")
	ctx = auth.WithActiveOrgForTest(ctx, "org_1")
	return auth.WithMembershipsForTest(ctx,
		[]domain.Membership{{OrgID: "org_1", UserID: "user_1", Role: role, Source: source}})
}

// debugCtxCrossOrg builds a context where the membership's OrgID does not
// match the active org — the "wrong org" branch of debugAllowed's per-
// membership loop (debug.go: `if m.OrgID != orgID || m.UserID != uid`).
func debugCtxCrossOrg(role, source string) context.Context {
	ctx := auth.WithUserForTest(context.Background(), "user_1")
	ctx = auth.WithActiveOrgForTest(ctx, "org_1")
	return auth.WithMembershipsForTest(ctx,
		[]domain.Membership{{OrgID: "org_2", UserID: "user_1", Role: role, Source: source}})
}

func newTestRing() *debugbar.Ring {
	ring := debugbar.NewRing(8)
	rec := debugbar.NewRecorder(0)
	rec.SetRoute("GET /logs")
	rec.Add(debugbar.Query{SQL: "SELECT * FROM logs WHERE id = ?", Dur: 2 * time.Millisecond, Rows: 1, Caller: "logs_store.go:42"})
	ring.Push(rec.Finish("GET", "/logs", 200))
	return ring
}

func TestDebugListAllowsOwner(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests", nil).WithContext(debugCtx("owner", "invitation"))

	h.List(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "GET /logs") {
		t.Errorf("body does not mention the captured route")
	}
}

func TestDebugListRejectsViewer(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests", nil).WithContext(debugCtx("viewer", "invitation"))

	h.List(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for a viewer", rr.Code)
	}
}

// TestDebugListRejectsAPIKeyPrincipal pins spec D11. APIKeyMiddleware
// synthesizes Membership{Role: "admin", Source: "api_key"} (apikey.go:38-39),
// so a plain owner-or-admin role check returns true for any kops_ token. The
// failure is silent — nothing else in the system would notice.
func TestDebugListRejectsAPIKeyPrincipal(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests", nil).WithContext(debugCtx("admin", "api_key"))

	h.List(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for an api_key principal", rr.Code)
	}
}

// TestDebugListRejectsCrossOrgMembership witnesses the `m.OrgID != orgID`
// branch: an owner membership that belongs to a different org than the
// caller's active org must not satisfy the gate.
func TestDebugListRejectsCrossOrgMembership(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests", nil).WithContext(debugCtxCrossOrg("owner", "invitation"))

	h.List(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for a membership in a different org", rr.Code)
	}
}

func TestDebugDetailRendersGroupedQueries(t *testing.T) {
	ring := debugbar.NewRing(8)
	rec := debugbar.NewRecorder(0)
	rec.SetRoute("GET /endpoints")
	for i := 0; i < 20; i++ {
		rec.Add(debugbar.Query{SQL: "SELECT * FROM projects WHERE id = ?", Dur: time.Millisecond, Rows: 1, Caller: "project_store.go:88"})
	}
	c := rec.Finish("GET", "/endpoints", 200)
	ring.Push(c)

	h := NewDebugHandler(ring, testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests/"+c.ID, nil).WithContext(debugCtx("owner", "invitation"))
	req.SetPathValue("id", c.ID)

	h.Detail(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "project_store.go:88") {
		t.Errorf("body omits the caller attribution")
	}
	if !strings.Contains(body, "20×") {
		t.Errorf("body omits the repeat count")
	}
}

func TestDebugDetailEvictedCapture(t *testing.T) {
	h := NewDebugHandler(debugbar.NewRing(8), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests/zzz", nil).WithContext(debugCtx("owner", "invitation"))
	req.SetPathValue("id", "zzz")

	h.Detail(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for an evicted id", rr.Code)
	}
}

// TestDebugDetailRejectsCrossOrgMembership pins the gate on Detail, not just
// List — Detail had no gate test at all before this. The capture ID is real
// (pushed onto the ring) so a gate that wrongly allowed the request would
// render 200, not merely fall through to the separate "evicted" 404 branch.
func TestDebugDetailRejectsCrossOrgMembership(t *testing.T) {
	ring := debugbar.NewRing(8)
	rec := debugbar.NewRecorder(0)
	rec.SetRoute("GET /endpoints")
	c := rec.Finish("GET", "/endpoints", 200)
	ring.Push(c)

	h := NewDebugHandler(ring, testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests/"+c.ID, nil).WithContext(debugCtxCrossOrg("owner", "invitation"))
	req.SetPathValue("id", c.ID)

	h.Detail(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for a membership in a different org", rr.Code)
	}
}

func TestDebugListRendersEmptyRing(t *testing.T) {
	h := NewDebugHandler(debugbar.NewRing(8), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/requests", nil).WithContext(debugCtx("owner", "invitation"))

	h.List(rr, req)

	if rr.Code != 200 {
		t.Errorf("status = %d, want 200 on an empty ring", rr.Code)
	}
}

func TestDebugLastRendersBadgeFragment(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/last", nil).WithContext(debugCtx("owner", "invitation"))

	h.Last(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if strings.Contains(body, "<html") {
		t.Errorf("badge must be a bare fragment, not a full page")
	}
	if !strings.Contains(body, "1 q") {
		t.Errorf("badge omits the query count; got %q", body)
	}
}

func TestDebugLastEmptyRing(t *testing.T) {
	h := NewDebugHandler(debugbar.NewRing(8), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/last", nil).WithContext(debugCtx("owner", "invitation"))

	h.Last(rr, req)

	if rr.Code != 200 {
		t.Errorf("status = %d, want 200 on an empty ring", rr.Code)
	}
}

func TestDebugLastRejectsViewer(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/last", nil).WithContext(debugCtx("viewer", "invitation"))

	h.Last(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for a viewer", rr.Code)
	}
}

type fakeExplainer struct {
	gotQuery string
	plan     []string
}

func (f *fakeExplainer) ExplainQueryPlan(_ context.Context, q string) ([]string, error) {
	f.gotQuery = q
	return f.plan, nil
}

func TestDebugExplainReturnsPlan(t *testing.T) {
	ring := debugbar.NewRing(8)
	rec := debugbar.NewRecorder(0)
	rec.Add(debugbar.Query{SQL: "SELECT * FROM logs", Dur: time.Millisecond})
	c := rec.Finish("GET", "/logs", 200)
	ring.Push(c)

	fx := &fakeExplainer{plan: []string{"SCAN logs"}}
	h := NewDebugHandler(ring, testTemplates(t)).WithExplainer(fx)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/debug/requests/"+c.ID+"/explain?i=0", nil).
		WithContext(debugCtx("owner", "invitation"))
	req.SetPathValue("id", c.ID)

	h.Explain(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if fx.gotQuery != "SELECT * FROM logs" {
		t.Errorf("explainer got %q, want the captured SQL", fx.gotQuery)
	}
	if !strings.Contains(rr.Body.String(), "SCAN logs") {
		t.Errorf("body omits the plan; got %q", rr.Body.String())
	}
}

func TestDebugExplainBadIndex(t *testing.T) {
	ring := debugbar.NewRing(8)
	rec := debugbar.NewRecorder(0)
	rec.Add(debugbar.Query{SQL: "SELECT 1"})
	c := rec.Finish("GET", "/x", 200)
	ring.Push(c)

	h := NewDebugHandler(ring, testTemplates(t)).WithExplainer(&fakeExplainer{})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/debug/requests/"+c.ID+"/explain?i=99", nil).
		WithContext(debugCtx("owner", "invitation"))
	req.SetPathValue("id", c.ID)

	h.Explain(rr, req)

	if rr.Code != 400 {
		t.Errorf("status = %d, want 400 for an out-of-range index", rr.Code)
	}
}

func TestDebugExplainRejectsViewer(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t)).WithExplainer(&fakeExplainer{})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/debug/requests/1/explain?i=0", nil).
		WithContext(debugCtx("viewer", "invitation"))
	req.SetPathValue("id", "1")

	h.Explain(rr, req)

	if rr.Code != 404 {
		t.Errorf("status = %d, want 404 for a viewer", rr.Code)
	}
}

// TestDebugLastScopesToPath pins the fix for a defect the server-side tests
// could not see: one page view produces several captures, because the page
// fires its own HTMX sub-requests. /logs triggers /logs/sparks and /logs/tail,
// each of which lands in the ring AFTER the page itself. Ring.Latest() then
// returns a sub-request and the badge reports its query count as the page's.
//
// The ring below is built in that exact order, so a regression to Latest()
// returns the 2-query sub-request instead of the 5-query page.
func TestDebugLastScopesToPath(t *testing.T) {
	ring := debugbar.NewRing(8)

	page := debugbar.NewRecorder(0)
	page.SetRoute("GET /logs")
	for i := 0; i < 5; i++ {
		page.Add(debugbar.Query{SQL: "SELECT * FROM logs WHERE id = ?", Dur: time.Millisecond})
	}
	ring.Push(page.Finish("GET", "/logs", 200))

	sub := debugbar.NewRecorder(0)
	sub.SetRoute("GET /logs/tail")
	for i := 0; i < 2; i++ {
		sub.Add(debugbar.Query{SQL: "SELECT * FROM logs LIMIT ?", Dur: time.Millisecond})
	}
	ring.Push(sub.Finish("GET", "/logs/tail", 200)) // newest — Latest() returns this

	h := NewDebugHandler(ring, testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/last?path=/logs", nil).
		WithContext(debugCtx("owner", "invitation"))

	h.Last(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "5 q") {
		t.Errorf("badge body = %q, want the 5-query /logs capture — it is showing a sub-request instead", body)
	}
	if strings.Contains(body, "2 q") {
		t.Errorf("badge body = %q, want the page capture, got the /logs/tail sub-request", body)
	}
}

// TestDebugLastFallsBackWithoutPath keeps the no-path behaviour working, which
// the first fetch after a restart relies on.
func TestDebugLastFallsBackWithoutPath(t *testing.T) {
	h := NewDebugHandler(newTestRing(), testTemplates(t))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/debug/last", nil).
		WithContext(debugCtx("owner", "invitation"))

	h.Last(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "1 q") {
		t.Errorf("body = %q, want the newest capture when no path is supplied", rr.Body.String())
	}
}
