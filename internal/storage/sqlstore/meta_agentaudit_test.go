// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestInsertAgentAuditStoresPrivacy(t *testing.T) {
	s, db := newTestStore(t)
	ctx := context.Background()
	if err := s.InsertAgentAudit(ctx, &domain.AgentAuditRow{
		ID: "aud_privacy", OrgID: "org_1", KeyID: "agk_1", OwnerUserID: "u_1", Timestamp: time.Now(),
		Method: "GET", Route: "GET /api/v1/agent/whoami", InputJSON: "{}", Status: 200, Privacy: "raw",
	}); err != nil {
		t.Fatalf("InsertAgentAudit: %v", err)
	}
	var got string
	if err := db.SQL().QueryRowContext(ctx, `SELECT privacy FROM agent_audit WHERE id = ?`, "aud_privacy").Scan(&got); err != nil || got != "raw" {
		t.Fatalf("privacy = %q, %v; want raw", got, err)
	}
}

func TestOrgPrivacySecretIsCreatedOnceAndPerOrg(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)
	mustOrgForRouting(t, ctx, s, "org_2")

	a1, err := s.OrgPrivacySecret(ctx, "org_1")
	if err != nil || len(a1) != 32 {
		t.Fatalf("first call: %d bytes, %v", len(a1), err)
	}
	a2, err := s.OrgPrivacySecret(ctx, "org_1")
	if err != nil || !bytes.Equal(a1, a2) {
		t.Fatalf("second call returned a different secret (%v)", err)
	}
	b, err := s.OrgPrivacySecret(ctx, "org_2")
	if err != nil || bytes.Equal(a1, b) {
		t.Fatalf("two orgs share a secret (%v)", err)
	}
}

func TestAgentAuditInsertListAndPrune(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)

	row := func(id string, ts time.Time) *domain.AgentAuditRow {
		return &domain.AgentAuditRow{
			ID: id, OrgID: "org_1", KeyID: "agk_1", OwnerUserID: "u_1", Timestamp: ts,
			DurationMS: 12, Client: "claude-code/2.1", Tool: "kissops_status", Method: "GET",
			Route: "GET /api/v1/agent/status", ProjectID: "p_a", InputJSON: `{"query":{}}`,
			OutputGz: []byte{0x1f, 0x8b, 1, 2}, OutputBytes: 300000, OutputTruncated: true,
			OutputSHA256: "abc", RowCount: 7, Status: 200,
		}
	}
	if err := s.InsertAgentAudit(ctx, row("aud_old", now.Add(-31*24*time.Hour))); err != nil {
		t.Fatalf("InsertAgentAudit: %v", err)
	}
	if err := s.InsertAgentAudit(ctx, row("aud_mid", now.Add(-20*24*time.Hour))); err != nil {
		t.Fatalf("InsertAgentAudit: %v", err)
	}
	if err := s.InsertAgentAudit(ctx, row("aud_new", now)); err != nil {
		t.Fatalf("InsertAgentAudit: %v", err)
	}
	other := row("aud_other_org", now.Add(-40*24*time.Hour))
	other.OrgID = "org_2"
	if err := s.InsertAgentAudit(ctx, other); err != nil {
		t.Fatalf("InsertAgentAudit: %v", err)
	}

	got, err := s.ListAgentAudit(ctx, "org_1", "agk_1", 10)
	if err != nil || len(got) != 3 {
		t.Fatalf("ListAgentAudit: %d rows, %v", len(got), err)
	}
	r := got[0]
	if r.ID != "aud_new" || !r.OutputTruncated || r.OutputBytes != 300000 || r.RowCount != 7 || r.Status != 200 ||
		!bytes.Equal(r.OutputGz, []byte{0x1f, 0x8b, 1, 2}) || r.Client != "claude-code/2.1" || !r.Timestamp.Equal(now) {
		t.Fatalf("row did not round-trip: %+v", r)
	}

	n, err := s.PruneAgentAudit(ctx, "org_1", now.Add(-30*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune at 30 days: n=%d err=%v, want 1", n, err)
	}
	n, err = s.PruneAgentAudit(ctx, "org_1", now.Add(-15*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune at 15 days: n=%d err=%v, want 1", n, err)
	}
	if got, _ := s.ListAgentAudit(ctx, "org_2", "agk_1", 10); len(got) != 1 {
		t.Fatalf("pruning org_1 touched org_2: %d rows left", len(got))
	}
}

// TestPruneAgentAuditRunsInBatches seeds more than two batches so a loop that
// stops after one batch leaves rows behind.
func TestPruneAgentAuditRunsInBatches(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	total := 2*agentAuditPruneChunk + 3
	for i := 0; i < total; i++ {
		if err := s.InsertAgentAudit(ctx, &domain.AgentAuditRow{
			ID: fmt.Sprintf("aud_%04d", i), OrgID: "org_1", KeyID: "agk_1", OwnerUserID: "u_1",
			Timestamp: now.Add(-40 * 24 * time.Hour), Method: "GET", Route: "GET /api/v1/agent/whoami", Status: 200,
		}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.PruneAgentAudit(ctx, "org_1", now.Add(-30*24*time.Hour))
	if err != nil || n != int64(total) {
		t.Fatalf("pruned %d, err %v; want %d", n, err, total)
	}
}

func TestRetentionPolicyAgentAuditDays(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	mustOrg(t, s)
	pol := domain.DefaultSelfHosted("org_1", time.Now())
	if pol.AgentAuditDays != 30 {
		t.Fatalf("default AgentAuditDays = %d, want 30", pol.AgentAuditDays)
	}
	pol.AgentAuditDays = 15
	if err := s.UpsertRetentionPolicy(ctx, &pol); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRetentionPolicy(ctx, "org_1")
	if err != nil || got.AgentAuditDays != 15 {
		t.Fatalf("round-trip: %+v %v", got, err)
	}
	for in, want := range map[int]int{0: 30, 15: 15, 30: 30, 7: 30, 365: 30} {
		if d := (domain.RetentionPolicy{AgentAuditDays: in}).AgentAuditRetentionDays(); d != want {
			t.Errorf("AgentAuditRetentionDays(%d) = %d, want %d", in, d, want)
		}
	}
}

// TestEventStorePruneIncludesAgentAudit pins the wiring: retention.Pruner
// only calls EventStore.Prune, so the audit log must be pruned from there.
func TestEventStorePruneIncludesAgentAudit(t *testing.T) {
	meta, db := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	for id, age := range map[string]time.Duration{"aud_16d": 16 * 24 * time.Hour, "aud_1d": 24 * time.Hour} {
		if err := meta.InsertAgentAudit(ctx, &domain.AgentAuditRow{
			ID: id, OrgID: "org_1", KeyID: "agk_1", OwnerUserID: "u_1", Timestamp: now.Add(-age),
			Method: "GET", Route: "GET /api/v1/agent/whoami", Status: 200,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewEventStore(db).Prune(ctx, domain.RetentionPolicy{OrgID: "org_1", AgentAuditDays: 15}, now); err != nil {
		t.Fatal(err)
	}
	got, _ := meta.ListAgentAudit(ctx, "org_1", "agk_1", 10)
	if len(got) != 1 || got[0].ID != "aud_1d" {
		t.Fatalf("after prune: %+v, want only aud_1d", got)
	}
}

func TestListAgentAuditCallsFiltersAndPages(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	base := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	const groups, whoami = "GET /api/v1/agent/groups", "GET /api/v1/agent/whoami"
	type seed struct {
		id      string
		key     domain.AgentKeyID
		project domain.ProjectID
		tool    string
		route   string
		status  int
		age     time.Duration
	}
	seeds := []seed{
		{"aud_1", "agk_a", "p_a", "kissops_errors_list", groups, 200, 1 * time.Minute},
		{"aud_2", "agk_a", "p_b", "kissops_errors_list", groups, 404, 2 * time.Minute},
		{"aud_3", "agk_b", "", "kissops_whoami", whoami, 200, 3 * time.Minute},
		{"aud_4", "agk_b", "p_a", "", groups, 403, 4 * time.Minute},
		{"aud_5", "agk_a", "p_a", "kissops_status", groups, 500, 5 * time.Minute},
		{"aud_6a", "agk_a", "p_a", "kissops_status", groups, 200, 6 * time.Minute},
		{"aud_6b", "agk_a", "p_a", "kissops_status", groups, 429, 6 * time.Minute},
	}
	status := map[string]int{}
	for _, sd := range seeds {
		status[sd.id] = sd.status
		if err := s.InsertAgentAudit(ctx, &domain.AgentAuditRow{
			ID: sd.id, OrgID: "org_1", KeyID: sd.key, OwnerUserID: "u_1", Timestamp: base.Add(-sd.age),
			Tool: sd.tool, Method: "GET", Route: sd.route, ProjectID: sd.project, InputJSON: `{"query":{"project":["a"]}}`,
			OutputGz: []byte{0x1f, 0x8b, 9}, OutputBytes: 42, Status: sd.status, Privacy: "pseudonymize",
		}); err != nil {
			t.Fatalf("InsertAgentAudit %s: %v", sd.id, err)
		}
	}
	if err := s.InsertAgentAudit(ctx, &domain.AgentAuditRow{
		ID: "aud_other", OrgID: "org_2", KeyID: "agk_a", OwnerUserID: "u_2", Timestamp: base,
		Method: "GET", Route: groups, InputJSON: "{}", Status: 200,
	}); err != nil {
		t.Fatalf("InsertAgentAudit other org: %v", err)
	}

	ids := func(q domain.AgentAuditQuery) []string {
		t.Helper()
		q.OrgID = "org_1"
		rows, err := s.ListAgentAuditCalls(ctx, q)
		if err != nil {
			t.Fatalf("ListAgentAuditCalls(%+v): %v", q, err)
		}
		out := []string{}
		for _, r := range rows {
			if r.OutputGz != nil {
				t.Errorf("%s: a listing loaded the output blob", r.ID)
			}
			out = append(out, r.ID)
		}
		return out
	}
	newestFirst := []string{"aud_1", "aud_2", "aud_3", "aud_4", "aud_5", "aud_6b", "aud_6a"}
	for _, tc := range []struct {
		name string
		q    domain.AgentAuditQuery
		want []string
	}{
		{"everything, newest first, id breaking ties", domain.AgentAuditQuery{}, newestFirst},
		{"one key", domain.AgentAuditQuery{KeyID: "agk_b"}, []string{"aud_3", "aud_4"}},
		{"visible projects drop other projects and calls naming none", domain.AgentAuditQuery{ProjectIDs: []domain.ProjectID{"p_a"}}, []string{"aud_1", "aud_4", "aud_5", "aud_6b", "aud_6a"}},
		{"no visible project", domain.AgentAuditQuery{ProjectIDs: []domain.ProjectID{}}, []string{}},
		{"tool header", domain.AgentAuditQuery{Tool: "kissops_whoami"}, []string{"aud_3"}},
		{"route", domain.AgentAuditQuery{Tool: whoami}, []string{"aud_3"}},
		{"since is inclusive", domain.AgentAuditQuery{Since: base.Add(-4 * time.Minute)}, []string{"aud_1", "aud_2", "aud_3", "aud_4"}},
		{"after a cursor", domain.AgentAuditQuery{Before: domain.AgentAuditCursor{TS: base.Add(-2 * time.Minute), ID: "aud_2"}}, []string{"aud_3", "aud_4", "aud_5", "aud_6b", "aud_6a"}},
		{"after a cursor inside a tie", domain.AgentAuditQuery{Before: domain.AgentAuditCursor{TS: base.Add(-6 * time.Minute), ID: "aud_6b"}}, []string{"aud_6a"}},
		{"limit", domain.AgentAuditQuery{Limit: 2}, []string{"aud_1", "aud_2"}},
	} {
		if got := ids(tc.q); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// The SQL status filter and domain.AgentCallStatus agree on every row.
	for _, class := range []string{domain.AgentCallOK, domain.AgentCallDenied, domain.AgentCallError} {
		var want []string
		for _, id := range newestFirst {
			if domain.AgentCallStatus(status[id]) == class {
				want = append(want, id)
			}
		}
		if got := ids(domain.AgentAuditQuery{Status: class}); !slices.Equal(got, want) {
			t.Errorf("status %s: %v, want %v", class, got, want)
		}
	}
	if _, err := s.ListAgentAuditCalls(ctx, domain.AgentAuditQuery{OrgID: "org_1", Status: "weird"}); err == nil {
		t.Error("an unknown status filter must be an error")
	}

	got, err := s.GetAgentAuditCall(ctx, "org_1", "aud_5")
	if err != nil || got.KeyID != "agk_a" || got.Status != 500 || got.Privacy != "pseudonymize" || got.OutputBytes != 42 ||
		!bytes.Equal(got.OutputGz, []byte{0x1f, 0x8b, 9}) || !got.Timestamp.Equal(base.Add(-5*time.Minute)) {
		t.Fatalf("GetAgentAuditCall = %+v, %v", got, err)
	}
	if _, err := s.GetAgentAuditCall(ctx, "org_1", "aud_other"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("another org's row: err = %v, want ErrNotFound", err)
	}
}
