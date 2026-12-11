// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// TestJourneyAlertDedupIsPerProject: a dedup_key sent to POST /v1/alerts
// belongs to the project whose credential sent it. Project A's DSN token and
// routing key can neither resolve nor bump project B's open alert of the same
// key — a trigger opens A's own alert, so both projects hold one at once — and
// B's own credential still bumps and resolves B's.
func TestJourneyAlertDedupIsPerProject(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		s := a.Seed()
		orgCtx := a.OrgCtx(s.OrgID)
		now := a.Clock.Now()

		const projB = domain.ProjectID("p_dedup_b")
		if err := a.C.Meta.CreateProject(orgCtx, &domain.Project{
			ID: projB, OrgID: s.OrgID, Slug: "dedup-b", Name: "Dedup B", CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateProject: %v", err)
		}
		const tokenB = "dedupbtoken0123456789abcdef"
		if err := a.C.Meta.CreateIngestToken(orgCtx, &domain.IngestToken{
			ID: "tok_dedup_b", OrgID: s.OrgID, ProjectID: projB, Token: tokenB, CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateIngestToken: %v", err)
		}
		const keyA = "rk_dedup_a_0123456789abcdef"
		if err := a.C.Meta.CreateRoutingKey(orgCtx, &domain.RoutingKey{
			ID: "rkid_dedup_a", OrgID: s.OrgID, ProjectID: s.ProjectID, Name: "dedup", Token: keyA, CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateRoutingKey: %v", err)
		}
		tokenA := s.DSNToken
		const dedup = "db-master-down"

		post := func(token, action string) {
			t.Helper()
			body := fmt.Sprintf(`{"event_action":%q,"dedup_key":%q,"title":"DB master down","severity":"error"}`, action, dedup)
			req := httptest.NewRequest(http.MethodPost, "/v1/alerts", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			a.Anon().Do(req).MustStatus(http.StatusAccepted)
		}
		// openByProject is each open alert of the key, by project.
		openByProject := func() map[domain.ProjectID]domain.Alert {
			t.Helper()
			alerts, err := a.C.Meta.ListOpenAlerts(orgCtx, s.OrgID)
			if err != nil {
				t.Fatalf("ListOpenAlerts: %v", err)
			}
			out := map[domain.ProjectID]domain.Alert{}
			for _, al := range alerts {
				if al.DedupKey == dedup {
					out[al.ProjectID] = al
				}
			}
			return out
		}
		wantOpen := func(step string, fired map[domain.ProjectID]int64) {
			t.Helper()
			got := map[domain.ProjectID]int64{}
			for p, al := range openByProject() {
				got[p] = al.FiredCount
			}
			if !maps.Equal(got, fired) {
				t.Fatalf("%s: open %q alerts, project → fired count = %v, want %v", step, dedup, got, fired)
			}
		}

		post(tokenB, "trigger")
		wantOpen("B's DSN token opens the key", map[domain.ProjectID]int64{projB: 1})

		post(tokenA, "resolve")
		post(keyA, "resolve")
		wantOpen("A's DSN token and routing key resolve the key", map[domain.ProjectID]int64{projB: 1})

		post(tokenA, "trigger")
		wantOpen("A's DSN token triggers the key", map[domain.ProjectID]int64{s.ProjectID: 1, projB: 1})
		post(keyA, "trigger")
		wantOpen("A's routing key triggers the key", map[domain.ProjectID]int64{s.ProjectID: 2, projB: 1})

		post(tokenB, "trigger")
		wantOpen("B's DSN token triggers the key again", map[domain.ProjectID]int64{s.ProjectID: 2, projB: 2})

		b := openByProject()[projB]
		post(tokenB, "resolve")
		wantOpen("B's DSN token resolves the key", map[domain.ProjectID]int64{s.ProjectID: 2})
		if got, err := a.C.Meta.GetAlert(orgCtx, s.OrgID, b.ID); err != nil || got.Status != domain.AlertStatusResolved || got.ResolvedReason != "external" {
			t.Errorf("B's alert after B's resolve = %+v (%v), want resolved, reason external", got, err)
		}
	})
}
