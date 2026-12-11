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
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/web"
)

// alertDetailTestEnv mirrors rotationsTestEnv: real in-memory SQLite +
// real parsed templates so we exercise the same template + handler code
// that ships to prod. The fix this regression-protects: the assignee
// dropdown was comparing a *UserID pointer via `printf "%s"` which
// renders as "%!s(*domain.UserID=0xc0…)" and never matched a roster
// UserID — so the `selected` attribute was never set.
type alertDetailTestEnv struct {
	t       *testing.T
	ctx     context.Context
	meta    *sqlstore.MetaStore
	h       *AlertsHandler
	orgID   domain.OrgID
	caller  domain.UserID
	alertID domain.AlertID
}

func newAlertDetailTestEnv(t *testing.T) *alertDetailTestEnv {
	t.Helper()
	ctx := context.Background()
	db, err := sqlstore.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	meta := sqlstore.NewMetaStore(db)
	tmpl, err := web.Templates()
	if err != nil {
		t.Fatalf("templates: %v", err)
	}
	h := NewAlertsHandler(meta, tmpl)

	orgID := domain.OrgID("o1")
	if err := meta.CreateOrg(ctx, &domain.Org{ID: orgID, Name: "o1", Plan: "saas_pro", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	// One user (Alice = caller / assignee) + one other (Bob) so the
	// roster has >1 option.
	for _, u := range []struct {
		id    domain.UserID
		email string
	}{
		{"u_alice", "alice@acme-agency.com"},
		{"u_bob", "bob@acme-agency.com"},
	} {
		if err := meta.CreateUser(ctx, &domain.User{ID: u.id, Email: u.email, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		if err := meta.AddMembership(ctx, &domain.Membership{
			OrgID: orgID, UserID: u.id, Role: "responder",
			JoinedAt: time.Now().UTC(), Source: "test",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Default policy for OpenAlert.
	if err := meta.UpsertEscalationPolicy(ctx, &domain.EscalationPolicy{
		ID: "ep_1", OrgID: orgID, Name: "default", IsDefault: true,
		Stages: []domain.EscalationStage{{DelaySeconds: 0}}, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	// One alert.
	now := time.Now().UTC()
	if _, err := meta.OpenAlert(ctx, &domain.Alert{
		ID: "al_1", OrgID: orgID, Source: domain.AlertSourceIngest,
		Severity: domain.SeverityError, Title: "DB down", DedupKey: "k1",
		OpenedAt: now, LastFiredAt: now, PolicyID: "ep_1",
	}); err != nil {
		t.Fatal(err)
	}
	return &alertDetailTestEnv{
		t: t, ctx: ctx, meta: meta, h: h,
		orgID: orgID, caller: "u_alice", alertID: "al_1",
	}
}

func (env *alertDetailTestEnv) getDetail() *httptest.ResponseRecorder {
	env.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/alerts/"+string(env.alertID), nil)
	ctx := auth.WithUserForTest(env.ctx, env.caller)
	ctx = auth.WithActiveOrgForTest(ctx, env.orgID)
	req = req.WithContext(ctx)
	req.SetPathValue("id", string(env.alertID))
	rr := httptest.NewRecorder()
	env.h.Detail(rr, req)
	return rr
}

// TestAlertDetail_AssigneeSelectedAfterAssign is the regression for the
// bug shown in the screenshot: assigning a user, reloading the detail
// page, the dropdown still read "— unassigned —" and the "clear" button
// was hidden. Cause: template was comparing *UserID via printf %s.
func TestAlertDetail_AssigneeSelectedAfterAssign(t *testing.T) {
	env := newAlertDetailTestEnv(t)

	// Initial state — no assignee yet. Dropdown's "unassigned" is selected,
	// and the clear button is NOT rendered.
	rr := env.getDetail()
	body := rr.Body.String()
	if !strings.Contains(body, `<option value="" selected>— unassigned —</option>`) {
		t.Errorf("initial render: 'unassigned' option should be selected. body excerpt:\n%s", excerptN(body, "unassigned", 120))
	}
	if strings.Contains(body, `action="/alerts/al_1/unassign"`) {
		t.Errorf("initial render: clear button must NOT be present when no assignee")
	}

	// Assign Alice via the store (bypass the handler — we're testing render only).
	uid := domain.UserID("u_alice")
	if err := env.meta.AssignAlert(env.ctx, env.orgID, env.alertID, &uid); err != nil {
		t.Fatalf("AssignAlert: %v", err)
	}

	// Reload — dropdown should now show alice@ as selected AND the clear
	// button should appear.
	rr = env.getDetail()
	body = rr.Body.String()
	if !strings.Contains(body, `<option value="u_alice" selected>alice@acme-agency.com</option>`) {
		t.Errorf("after assign: alice's option must carry `selected`. body excerpt:\n%s", excerptN(body, "alice@", 200))
	}
	if !strings.Contains(body, `action="/alerts/al_1/unassign"`) {
		t.Errorf("after assign: clear (unassign) button must be present")
	}
	// And the unassigned-option should NOT be the selected one.
	if strings.Contains(body, `<option value="" selected>— unassigned —</option>`) {
		t.Errorf("after assign: 'unassigned' option must NOT be selected")
	}
}

// excerptN finds `marker` in s and returns up to n chars around it.
func excerptN(s, marker string, n int) string {
	i := strings.Index(s, marker)
	if i < 0 {
		return "(marker " + marker + " not found in body of len " + itoa(len(s)) + ")"
	}
	start := i - n/2
	if start < 0 {
		start = 0
	}
	end := i + n/2
	if end > len(s) {
		end = len(s)
	}
	return s[start:end]
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	out := ""
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		out = string(rune('0'+i%10)) + out
		i /= 10
	}
	if neg {
		out = "-" + out
	}
	return out
}
