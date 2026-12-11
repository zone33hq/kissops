// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package plan

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestSelfHostedGetsEverything pins the rule in the package comment: plans
// limit the hosted service, never the self-hosted product.
func TestSelfHostedGetsEverything(t *testing.T) {
	o := &domain.Org{Plan: TierSelfHosted}
	// Add every new Can* gate to this map — this test is the only thing
	// pinning the rule that self_hosted always gets the maximum.
	for name, ok := range map[string]bool{
		"IsPro": IsPro(o), "CanSeeFullTimeline": CanSeeFullTimeline(o), "CanComment": CanComment(o),
		"CanBulkAction": CanBulkAction(o), "CanManagedTelco": CanManagedTelco(o),
		"CanArchive": CanArchive(o), "CanBYOB": CanBYOB(o),
	} {
		if !ok {
			t.Errorf("%s is false for self_hosted", name)
		}
	}
	if MaxHistoryDays(o) != 0 {
		t.Error("self_hosted has a history window")
	}
	if VisibleTimelineKinds(o) != nil {
		t.Error("self_hosted does not see every timeline kind")
	}
}

func TestIsPro(t *testing.T) {
	cases := map[string]bool{
		TierSelfHosted: true, // self-hosted gets all features
		TierPro:        true,
		TierStarter:    false,
		"":             false,
		"unknown":      false,
	}
	for plan, want := range cases {
		if got := IsPro(&domain.Org{Plan: plan}); got != want {
			t.Errorf("IsPro(%q) = %v, want %v", plan, got, want)
		}
	}
	if IsPro(nil) {
		t.Errorf("IsPro(nil) should be false")
	}
}

func TestGates(t *testing.T) {
	pro := &domain.Org{Plan: TierPro}
	starter := &domain.Org{Plan: TierStarter}

	for _, fn := range []struct {
		name string
		f    func(*domain.Org) bool
	}{
		{"CanSeeFullTimeline", CanSeeFullTimeline},
		{"CanComment", CanComment},
		{"CanBulkAction", CanBulkAction},
	} {
		if !fn.f(pro) {
			t.Errorf("%s(pro) = false, want true", fn.name)
		}
		if fn.f(starter) {
			t.Errorf("%s(starter) = true, want false", fn.name)
		}
	}
}

func TestMaxHistoryDays(t *testing.T) {
	if d := MaxHistoryDays(&domain.Org{Plan: TierPro}); d != 0 {
		t.Errorf("pro days = %d, want 0 (unlimited)", d)
	}
	if d := MaxHistoryDays(&domain.Org{Plan: TierStarter}); d != 7 {
		t.Errorf("starter days = %d, want 7", d)
	}
}

func TestVisibleTimelineKinds(t *testing.T) {
	if k := VisibleTimelineKinds(&domain.Org{Plan: TierPro}); k != nil {
		t.Errorf("pro kinds = %v, want nil (all)", k)
	}
	got := VisibleTimelineKinds(&domain.Org{Plan: TierStarter})
	// Starter sees the alert's lifecycle and whether the page went out. It
	// does not see collaboration kinds (assignment, comments, links).
	want := []string{
		domain.TimelineKindFired,
		domain.TimelineKindAcked,
		domain.TimelineKindResolved,
		domain.TimelineKindNotified,
		domain.TimelineKindNotifyFailed,
		domain.TimelineKindStageSkipped,
	}
	if len(got) != len(want) {
		t.Fatalf("starter kinds = %v, want %v", got, want)
	}
	for i, k := range want {
		if got[i] != k {
			t.Errorf("starter kinds[%d] = %q, want %q", i, got[i], k)
		}
	}
	for _, hidden := range []string{domain.TimelineKindCommented, domain.TimelineKindAssigned} {
		for _, k := range got {
			if k == hidden {
				t.Errorf("starter sees %q", hidden)
			}
		}
	}
}

func TestWriteUpgradeRequired_JSON(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	WriteUpgradeRequired(w, r, "comments")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content-type = %q, want application/json", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["error"] != "plan_required" || body["upgrade"] != TierPro || body["feature"] != "comments" {
		t.Errorf("unexpected body: %+v", body)
	}
}

func TestWriteUpgradeRequired_HTMX(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r.Header.Set("HX-Request", "true")
	WriteUpgradeRequired(w, r, "comments")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content-type = %q, want text/html", ct)
	}
	if !strings.Contains(w.Body.String(), "Upgrade to Pro to use comments") {
		t.Errorf("body missing nudge text: %q", w.Body.String())
	}
}

func TestWriteUpgradeRequired_EscapesFeatureName(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r.Header.Set("HX-Request", "true")
	WriteUpgradeRequired(w, r, "<script>x</script>")
	if strings.Contains(w.Body.String(), "<script>") {
		t.Errorf("feature name not escaped: %q", w.Body.String())
	}
}

func TestCanArchiveAndBYOB(t *testing.T) {
	cases := []struct {
		plan          string
		archive, byob bool
	}{
		{TierSelfHosted, true, true},
		{TierStarter, false, false},
		{TierPro, true, false},
		{TierAgency, true, true},
	}
	for _, c := range cases {
		o := &domain.Org{Plan: c.plan}
		if CanArchive(o) != c.archive || CanBYOB(o) != c.byob {
			t.Errorf("%s: archive=%v byob=%v", c.plan, CanArchive(o), CanBYOB(o))
		}
	}
	if CanArchive(nil) || CanBYOB(nil) {
		t.Error("nil org gets nothing")
	}
}
