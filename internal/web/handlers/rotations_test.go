// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/web"
)

// rotationsTestEnv wraps the setup needed to exercise the rotations handler
// against a real in-memory SQLite store + real templates. Avoids stubbing
// the MetaStore so we exercise the same validation paths as production.
type rotationsTestEnv struct {
	t      *testing.T
	ctx    context.Context
	db     *sqlstore.DB
	meta   *sqlstore.MetaStore
	h      *RotationsHandler
	orgID  domain.OrgID
	caller domain.UserID
	users  map[string]domain.UserID // email → id, for ergonomics
}

func newRotationsTestEnv(t *testing.T) *rotationsTestEnv {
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
	h := NewRotationsHandler(meta, tmpl)

	// Seed org + four users so every verb has plenty to chew on.
	orgID := domain.OrgID("o1")
	if err := meta.CreateOrg(ctx, &domain.Org{ID: orgID, Name: "o1", Plan: "saas_pro", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	env := &rotationsTestEnv{
		t: t, ctx: ctx, db: db, meta: meta, h: h, orgID: orgID,
		users: map[string]domain.UserID{},
	}
	for _, e := range []string{"alice@x.com", "bob@x.com", "charlie@x.com", "dave@x.com"} {
		uid := domain.UserID("u_" + strings.Split(e, "@")[0])
		if err := meta.CreateUser(ctx, &domain.User{ID: uid, Email: e, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatalf("create user %s: %v", e, err)
		}
		if err := meta.AddMembership(ctx, &domain.Membership{
			OrgID: orgID, UserID: uid, Role: "responder", JoinedAt: time.Now().UTC(), Source: "test",
		}); err != nil {
			t.Fatalf("add membership %s: %v", e, err)
		}
		env.users[e] = uid
	}
	env.caller = env.users["alice@x.com"]
	return env
}

// seedRotation creates a rotation with the given roster, ready for verb tests.
func (env *rotationsTestEnv) seedRotation(roster ...domain.UserID) domain.RotationID {
	env.t.Helper()
	// We need a default escalation policy for ResolvePolicyForOpen indirectly?
	// CreateRotation doesn't require one. We can skip.
	id := domain.RotationID("rot_test")
	if err := env.meta.CreateRotation(env.ctx, &domain.Rotation{
		ID: id, OrgID: env.orgID,
		Name: "Backend", Cadence: domain.RotationCadenceWeekly,
		HandoffDay: "monday", HandoffTime: "09:00", Timezone: "Europe/Paris",
		AnchorAt:  time.Date(2026, 5, 18, 9, 0, 0, 0, time.UTC),
		UserIDs:   roster,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		env.t.Fatalf("seed rotation: %v", err)
	}
	return id
}

// post simulates a form POST through the handler. Returns the recorded
// response so callers can assert status, redirect target, or response body.
func (env *rotationsTestEnv) post(target string, form url.Values, handler func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
	env.t.Helper()
	body := form.Encode()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Attach auth context.
	ctx := auth.WithUserForTest(env.ctx, env.caller)
	ctx = auth.WithActiveOrgForTest(ctx, env.orgID)
	req = req.WithContext(ctx)
	// PathValue uses the ServeMux pattern; for tests we stuff manually.
	req.SetPathValue("id", "rot_test")
	rr := httptest.NewRecorder()
	handler(rr, req)
	return rr
}

// ---------- Tests ----------

func TestRotationUpdate_VerbAddMember(t *testing.T) {
	env := newRotationsTestEnv(t)
	env.seedRotation(env.users["alice@x.com"], env.users["bob@x.com"])

	form := baseForm()
	form["user_ids"] = []string{string(env.users["alice@x.com"]), string(env.users["bob@x.com"])}
	form.Set("action", "add_member:"+string(env.users["charlie@x.com"]))
	rr := env.post("/rotations/rot_test", form, env.h.Update)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-render). body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	// Charlie's hidden input + email should now appear in the playlist column.
	if !strings.Contains(body, `value="u_charlie"`) {
		t.Errorf("response missing charlie's hidden input: body excerpt = %s", excerpt(body, 200))
	}
	// DB must NOT be touched yet.
	got, _ := env.meta.GetRotation(env.ctx, env.orgID, "rot_test")
	if len(got.UserIDs) != 2 {
		t.Errorf("DB roster changed during verb render: %v", got.UserIDs)
	}
}

func TestRotationUpdate_VerbAddDuplicateNoop(t *testing.T) {
	env := newRotationsTestEnv(t)
	env.seedRotation(env.users["alice@x.com"], env.users["bob@x.com"])

	form := baseForm()
	form["user_ids"] = []string{string(env.users["alice@x.com"]), string(env.users["bob@x.com"])}
	form.Set("action", "add_member:"+string(env.users["bob@x.com"]))
	rr := env.post("/rotations/rot_test", form, env.h.Update)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	// Bob should appear exactly once in the playlist.
	count := strings.Count(body, `name="user_ids" value="u_bob"`)
	if count != 1 {
		t.Errorf("bob count = %d, want 1 (no duplicate from verb)", count)
	}
}

func TestRotationUpdate_VerbRemoveMember(t *testing.T) {
	env := newRotationsTestEnv(t)
	env.seedRotation(env.users["alice@x.com"], env.users["bob@x.com"], env.users["charlie@x.com"])

	form := baseForm()
	form["user_ids"] = []string{
		string(env.users["alice@x.com"]),
		string(env.users["bob@x.com"]),
		string(env.users["charlie@x.com"]),
	}
	form.Set("action", "remove_member:1") // remove bob
	rr := env.post("/rotations/rot_test", form, env.h.Update)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	if strings.Contains(body, `name="user_ids" value="u_bob"`) {
		t.Errorf("bob still present after remove_member:1")
	}
	if !strings.Contains(body, `name="user_ids" value="u_alice"`) || !strings.Contains(body, `name="user_ids" value="u_charlie"`) {
		t.Errorf("alice or charlie missing after remove: %s", excerpt(body, 400))
	}
}

func TestRotationUpdate_VerbMoveUpDown(t *testing.T) {
	env := newRotationsTestEnv(t)
	env.seedRotation(env.users["alice@x.com"], env.users["bob@x.com"], env.users["charlie@x.com"])

	cases := []struct {
		name      string
		action    string
		formOrder []string
		wantOrder []string // expected user_ids order in re-rendered HTML
	}{
		{
			name:      "move bob up",
			action:    "move_up:1",
			formOrder: []string{"u_alice", "u_bob", "u_charlie"},
			wantOrder: []string{"u_bob", "u_alice", "u_charlie"},
		},
		{
			name:      "move bob down",
			action:    "move_down:1",
			formOrder: []string{"u_alice", "u_bob", "u_charlie"},
			wantOrder: []string{"u_alice", "u_charlie", "u_bob"},
		},
		{
			name:      "move_up:0 is noop",
			action:    "move_up:0",
			formOrder: []string{"u_alice", "u_bob", "u_charlie"},
			wantOrder: []string{"u_alice", "u_bob", "u_charlie"},
		},
		{
			name:      "move_down:last is noop",
			action:    "move_down:2",
			formOrder: []string{"u_alice", "u_bob", "u_charlie"},
			wantOrder: []string{"u_alice", "u_bob", "u_charlie"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := baseForm()
			form["user_ids"] = tc.formOrder
			form.Set("action", tc.action)
			rr := env.post("/rotations/rot_test", form, env.h.Update)
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d", rr.Code)
			}
			gotOrder := extractHiddenUserIDs(rr.Body.String())
			if !equalStrings(gotOrder, tc.wantOrder) {
				t.Errorf("order = %v, want %v", gotOrder, tc.wantOrder)
			}
		})
	}
}

func TestRotationUpdate_Save(t *testing.T) {
	env := newRotationsTestEnv(t)
	env.seedRotation(env.users["alice@x.com"], env.users["bob@x.com"])

	form := baseForm()
	// User has reordered + added charlie via prior verb interactions; this
	// is the final form-state that hits Save.
	form["user_ids"] = []string{
		string(env.users["charlie@x.com"]),
		string(env.users["alice@x.com"]),
		string(env.users["bob@x.com"]),
	}
	form.Set("action", "save")
	rr := env.post("/rotations/rot_test", form, env.h.Update)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303, body=%s", rr.Code, rr.Body.String())
	}
	if loc := rr.Header().Get("Location"); loc != "/rotations/rot_test" {
		t.Errorf("redirect Location = %q", loc)
	}
	got, _ := env.meta.GetRotation(env.ctx, env.orgID, "rot_test")
	if len(got.UserIDs) != 3 || got.UserIDs[0] != env.users["charlie@x.com"] {
		t.Errorf("persisted roster = %v, want [charlie, alice, bob]", got.UserIDs)
	}
}

func TestRotationUpdate_SaveEmptyRosterRejected(t *testing.T) {
	env := newRotationsTestEnv(t)
	env.seedRotation(env.users["alice@x.com"])

	form := baseForm()
	form["user_ids"] = []string{} // empty
	form.Set("action", "save")
	rr := env.post("/rotations/rot_test", form, env.h.Update)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (empty roster), body=%s", rr.Code, rr.Body.String())
	}
}

func TestRotationCreate_AutoSeedsCallerAsRoster(t *testing.T) {
	env := newRotationsTestEnv(t)

	form := baseForm()
	// Deliberately omit user_ids — the Create handler must auto-add caller.
	rr := env.post("/rotations", form, env.h.Create)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, body=%s", rr.Code, rr.Body.String())
	}
	loc := rr.Header().Get("Location")
	if !strings.HasPrefix(loc, "/rotations/rot_") {
		t.Errorf("redirect Location = %q, want /rotations/rot_…", loc)
	}
	// Pull the new rotation back out and verify its roster.
	rotID := domain.RotationID(strings.TrimPrefix(loc, "/rotations/"))
	got, err := env.meta.GetRotation(env.ctx, env.orgID, rotID)
	if err != nil {
		t.Fatalf("GetRotation: %v", err)
	}
	if len(got.UserIDs) != 1 || got.UserIDs[0] != env.caller {
		t.Errorf("auto-seeded roster = %v, want [%s]", got.UserIDs, env.caller)
	}
}

// ---------- helpers ----------

func baseForm() url.Values {
	v := url.Values{}
	v.Set("name", "Backend")
	v.Set("cadence", "weekly")
	v.Set("handoff_day", "monday")
	v.Set("handoff_time", "09:00")
	v.Set("timezone", "Europe/Paris")
	return v
}

// extractHiddenUserIDs scans the response body for every hidden input named
// user_ids and returns the values in document order. Brittle to markup
// changes — but reliable enough to assert the verb mutations directly.
func extractHiddenUserIDs(body string) []string {
	const needle = `name="user_ids" value="`
	var out []string
	for {
		i := strings.Index(body, needle)
		if i < 0 {
			break
		}
		rest := body[i+len(needle):]
		end := strings.Index(rest, `"`)
		if end < 0 {
			break
		}
		out = append(out, rest[:end])
		body = rest[end:]
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func excerpt(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
