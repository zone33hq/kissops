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

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

type fakeRetentionMeta struct {
	memberships []domain.Membership
	policy      *domain.RetentionPolicy
	saved       *domain.RetentionPolicy
}

func (f *fakeRetentionMeta) ListProjects(context.Context, domain.OrgID) ([]domain.Project, error) {
	return nil, nil
}
func (f *fakeRetentionMeta) GetMemberProjectScope(context.Context, domain.OrgID, domain.UserID) ([]domain.ProjectID, error) {
	return nil, nil
}
func (f *fakeRetentionMeta) ListOrgsForUser(context.Context, domain.UserID) ([]domain.OrgMembership, error) {
	return nil, nil
}
func (f *fakeRetentionMeta) CountInstanceErrorsSince(context.Context, time.Time, time.Time) (int, error) {
	return 0, nil
}
func (f *fakeRetentionMeta) ListMembershipsForOrg(context.Context, domain.OrgID) ([]domain.Membership, error) {
	return f.memberships, nil
}
func (f *fakeRetentionMeta) GetRetentionPolicy(context.Context, domain.OrgID) (*domain.RetentionPolicy, error) {
	if f.policy == nil {
		return nil, domain.ErrNotFound
	}
	return f.policy, nil
}
func (f *fakeRetentionMeta) UpsertRetentionPolicy(_ context.Context, p *domain.RetentionPolicy) error {
	cp := *p
	f.saved = &cp
	return nil
}

func retentionPost(t *testing.T, meta *fakeRetentionMeta, actor domain.UserID, form string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/settings/retention", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := auth.WithUserForTest(req.Context(), actor)
	ctx = auth.WithActiveOrgForTest(ctx, "o1")
	rec := httptest.NewRecorder()
	NewRetentionHandler(meta, nil).Save(rec, req.WithContext(ctx))
	return rec
}

func adminOnlyMeta() *fakeRetentionMeta {
	return &fakeRetentionMeta{memberships: []domain.Membership{
		{OrgID: "o1", UserID: "u_admin", Role: domain.RoleAdmin},
		{OrgID: "o1", UserID: "u_responder", Role: domain.RoleResponder},
	}}
}

func TestRetention_SaveUpdatesOnlySubmittedFields(t *testing.T) {
	meta := adminOnlyMeta()
	meta.policy = &domain.RetentionPolicy{
		OrgID: "o1", ErrorsDays: 14, AppLogDays: 7, AccessLogDays: 3,
		AuditLogDays: 30, MetricsDays: 14, PingsDays: 14,
		// Not on the form, and must survive untouched: the archive spec
		// reserves ColdLogDays and nothing may wire it up by accident.
		ColdLogDays: 90, TransactionsRawDays: 2,
	}
	rec := retentionPost(t, meta, "u_admin", "errors_days=7&access_log_days=1")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	got := meta.saved
	if got == nil {
		t.Fatal("nothing was saved")
		return
	}
	if got.ErrorsDays != 7 || got.AccessLogDays != 1 {
		t.Errorf("submitted fields not applied: errors=%d access=%d", got.ErrorsDays, got.AccessLogDays)
	}
	if got.AppLogDays != 7 || got.AuditLogDays != 30 {
		t.Errorf("untouched form fields changed: app=%d audit=%d", got.AppLogDays, got.AuditLogDays)
	}
	if got.ColdLogDays != 90 || got.TransactionsRawDays != 2 {
		t.Errorf("fields absent from the form were clobbered: cold=%d txraw=%d",
			got.ColdLogDays, got.TransactionsRawDays)
	}
}

// Zero means "never prune" to the pruner, so the form must not be able to
// express it — that is how someone fills a disk by typing a 0.
func TestRetention_RejectsOutOfRangeValues(t *testing.T) {
	for _, form := range []string{
		"errors_days=0",
		"errors_days=-5",
		"errors_days=99999",
		"errors_days=abc",
	} {
		meta := adminOnlyMeta()
		rec := retentionPost(t, meta, "u_admin", form)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", form, rec.Code)
		}
		if meta.saved != nil {
			t.Errorf("%s: a rejected form still wrote a policy", form)
		}
	}
}

// An org that has never opened the page has no stored row; the form must show
// the same defaults the pruner is already enforcing rather than zeroes.
func TestRetention_FallsBackToTheDefaultsThePrunerUses(t *testing.T) {
	meta := adminOnlyMeta() // policy == nil
	h := NewRetentionHandler(meta, nil)
	got := h.policyOrDefault(context.Background(), "o1")
	want := domain.DefaultSelfHosted("o1", got.UpdatedAt)
	if got.ErrorsDays != want.ErrorsDays || got.AccessLogDays != want.AccessLogDays {
		t.Fatalf("defaults = errors %d / access %d, want %d / %d",
			got.ErrorsDays, got.AccessLogDays, want.ErrorsDays, want.AccessLogDays)
	}
}

// The exposed set is a decision, not an accident: two competing log knobs, a
// reserved cold-tier field or internal perf aggregates on this page would each
// be a mistake. Pin it so adding one is deliberate.
func TestRetention_ExposesOnlyTheCustomerFacingKnobs(t *testing.T) {
	p := domain.DefaultSelfHosted("o1", domain.RetentionPolicy{}.UpdatedAt)
	var names []string
	for _, f := range retentionFields(&p) {
		names = append(names, f.Name)
	}
	want := []string{"errors_days", "app_log_days", "access_log_days", "audit_log_days", "metrics_days", "pings_days"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("exposed fields = %v, want %v", names, want)
	}
}

// TestRetention_PingsDaysHelpMentionsTheRollupSurvives pins the 2026-10-07
// copy fix: the field's help text used to only describe raw probe results,
// which read as "turning this down loses the uptime history" — it does not,
// because ping_rollup_daily (kept for PingRollupDays, 400 by default) is what
// the 90-day SLA figure and status page history actually read from.
func TestRetention_PingsDaysHelpMentionsTheRollupSurvives(t *testing.T) {
	p := domain.DefaultSelfHosted("o1", domain.RetentionPolicy{}.UpdatedAt)
	for _, f := range retentionFields(&p) {
		if f.Name != "pings_days" {
			continue
		}
		if !strings.Contains(f.Help, "90-day") {
			t.Fatalf("pings_days help = %q, want it to mention the 90-day uptime history surviving", f.Help)
		}
		return
	}
	t.Fatal("pings_days field not found")
}

// The agent audit log keeps 15 or 30 days (D11), nothing else.
func TestRetention_SaveAgentAuditDays(t *testing.T) {
	for _, tc := range []struct {
		form string
		code int
		want int
	}{
		{"agent_audit_days=30", http.StatusSeeOther, 30},
		{"agent_audit_days=15", http.StatusSeeOther, 15},
		{"errors_days=10", http.StatusSeeOther, 15}, // absent: left as it was
		{"agent_audit_days=7", http.StatusBadRequest, 0},
		{"agent_audit_days=abc", http.StatusBadRequest, 0},
	} {
		meta := adminOnlyMeta()
		meta.policy = &domain.RetentionPolicy{OrgID: "o1", ErrorsDays: 14, AgentAuditDays: 15}
		rec := retentionPost(t, meta, "u_admin", tc.form)
		if rec.Code != tc.code {
			t.Errorf("%s: status = %d, want %d", tc.form, rec.Code, tc.code)
			continue
		}
		if tc.code != http.StatusSeeOther {
			if meta.saved != nil {
				t.Errorf("%s: a rejected form still wrote a policy", tc.form)
			}
			continue
		}
		if meta.saved == nil || meta.saved.AgentAuditDays != tc.want {
			t.Errorf("%s: saved %+v, want agent_audit_days %d", tc.form, meta.saved, tc.want)
		}
	}
}
