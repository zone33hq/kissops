// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// fakeMonitorsStore is a minimal MonitorsAPIStore. UpsertPingMonitor mirrors
// the real ON CONFLICT(id) DO UPDATE: tls_expires_at is not in the SET
// clause, so an upsert never changes it — only UpdateMonitorTLSExpiry does.
type fakeMonitorsStore struct {
	projects map[domain.ProjectID]domain.Project
	monitors map[domain.PingMonitorID]domain.PingMonitor
	tlsCalls int
}

func newFakeMonitorsStore() *fakeMonitorsStore {
	return &fakeMonitorsStore{
		projects: map[domain.ProjectID]domain.Project{},
		monitors: map[domain.PingMonitorID]domain.PingMonitor{},
	}
}

func (f *fakeMonitorsStore) GetProject(_ context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error) {
	p, ok := f.projects[id]
	if !ok || p.OrgID != orgID {
		return nil, domain.ErrNotFound
	}
	return &p, nil
}

func (f *fakeMonitorsStore) ListPingMonitors(_ context.Context, orgID domain.OrgID) ([]domain.PingMonitor, error) {
	var out []domain.PingMonitor
	for _, m := range f.monitors {
		if m.OrgID == orgID {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeMonitorsStore) GetPingMonitor(_ context.Context, orgID domain.OrgID, id domain.PingMonitorID) (*domain.PingMonitor, error) {
	m, ok := f.monitors[id]
	if !ok || m.OrgID != orgID {
		return nil, domain.ErrNotFound
	}
	return &m, nil
}

func (f *fakeMonitorsStore) UpsertPingMonitor(_ context.Context, m *domain.PingMonitor) error {
	cp := *m
	if existing, ok := f.monitors[m.ID]; ok {
		cp.TLSExpiresAt = existing.TLSExpiresAt
	}
	f.monitors[m.ID] = cp
	return nil
}

func (f *fakeMonitorsStore) DeletePingMonitor(_ context.Context, orgID domain.OrgID, id domain.PingMonitorID) error {
	if m, ok := f.monitors[id]; ok && m.OrgID == orgID {
		delete(f.monitors, id)
	}
	return nil
}

func (f *fakeMonitorsStore) UpdateMonitorTLSExpiry(_ context.Context, orgID domain.OrgID, id domain.PingMonitorID, expiry *time.Time) error {
	f.tlsCalls++
	if m, ok := f.monitors[id]; ok && m.OrgID == orgID {
		m.TLSExpiresAt = expiry
		f.monitors[id] = m
	}
	return nil
}

// hiddenFrom returns a context where the current member is scoped to
// `visible` projects only — the pattern from chrome_scope_test.go ~170.
func hiddenFrom(ctx context.Context, visible ...domain.ProjectID) context.Context {
	projects := make([]domain.Project, len(visible))
	for i, id := range visible {
		projects[i] = domain.Project{ID: id}
	}
	return context.WithValue(ctx, chromeKey{}, Chrome{Scoped: true, Projects: projects})
}

type monitorResp struct {
	Monitor domain.PingMonitor `json:"monitor"`
}

func TestMonitorsAPI_Create_StoresBodyContains(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"Health","kind":"uptime","url":"https://x.example.com","body_contains":"OK"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp monitorResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Monitor.BodyContains != "OK" {
		t.Fatalf("BodyContains: want %q got %q", "OK", resp.Monitor.BodyContains)
	}
	stored, ok := store.monitors[resp.Monitor.ID]
	if !ok || stored.BodyContains != "OK" {
		t.Fatalf("store did not persist BodyContains: %+v", stored)
	}
	// Defaults still apply.
	if resp.Monitor.Method != "GET" || resp.Monitor.ExpectedStatus != 200 || resp.Monitor.TimeoutSeconds != 10 {
		t.Fatalf("defaults not applied: %+v", resp.Monitor)
	}
}

func TestMonitorsAPI_Create_UnknownProject404(t *testing.T) {
	store := newFakeMonitorsStore()
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_missing","name":"Health"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404 got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMonitorsAPI_Create_HiddenProject404(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"Health"}`
	ctx := hiddenFrom(authedCtx(context.Background()), "p_other")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404 got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.monitors) != 0 {
		t.Fatalf("monitor should not have been created: %+v", store.monitors)
	}
}

func TestMonitorsAPI_Create_UptimeWithoutURL400(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"Health","kind":"uptime"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestMonitorsAPI_Create_UptimeBadMethod400 covers item 4 of the final
// review: httpKind.Fields() declares method as a select of GET/HEAD/POST, and
// the runner's Tick skips forever any stored row whose kind Validate fails —
// so a method the API accepted without checking would create a monitor that
// is never probed and never explains why. Create must run the same
// probes.Lookup("uptime").Validate the runner does, before the row is ever
// stored.
func TestMonitorsAPI_Create_UptimeBadMethod400(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"Health","kind":"uptime","url":"https://x.example.com","method":"PUT"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
	const want = "Method must be one of GET, HEAD, POST"
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("body = %q, want to contain %q", rec.Body.String(), want)
	}
	if len(store.monitors) != 0 {
		t.Fatalf("monitor should not have been created: %+v", store.monitors)
	}
}

func TestMonitorsAPI_Update_UptimeBadMethod400(t *testing.T) {
	store := newFakeMonitorsStore()
	store.monitors["mon_1"] = domain.PingMonitor{
		ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "Old", Kind: "uptime",
		URL: "https://a.example.com", Method: "GET",
	}
	api := NewMonitorsAPI(store)

	body := `{"name":"Old","kind":"uptime","url":"https://a.example.com","method":"PUT"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
	if stored := store.monitors["mon_1"]; stored.Method != "GET" {
		t.Fatalf("monitor should not have been updated: %+v", stored)
	}
}

func TestMonitorsAPI_Create_UnknownKind400(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"Health","kind":"bogus"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestMonitorsAPI_ConfigValidatedByKind verifies a generic-kind monitor's
// Config is checked by that kind's own Validate (ValidateFields under the
// hood): an invalid "type" for a dns monitor 400s with the dns kind's own
// field-label message, not a generic "bad config" string.
func TestMonitorsAPI_ConfigValidatedByKind(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"x","kind":"dns","config":{"record":"example.org","type":"ZZ"}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
	const want = "Record type must be one of A, AAAA, CNAME, MX, TXT"
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("body = %q, want to contain %q", rec.Body.String(), want)
	}
}

// TestMonitorsAPI_LiteralVarRefRejected_GenericKind covers the coordinator's
// re-review finding: probes.ValidateFields now accepts a value that is
// exactly one ${NAME} reference (item 3 of the final review, for kissops
// validate's offline check), which would otherwise let a literal
// "${DB_HOSTPORT}" typed straight into the API pass Validate, get stored,
// and fail every probe forever with no way to fix it short of deleting the
// row. The API must reject it explicitly, before Validate ever sees it.
func TestMonitorsAPI_LiteralVarRefRejected_GenericKind(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"db","kind":"tcp","config":{"host":"${DB_HOSTPORT}"}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
	const want = "Host and port: variable references are only valid in kissops.yaml"
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("body = %q, want to contain %q", rec.Body.String(), want)
	}
	if len(store.monitors) != 0 {
		t.Fatalf("monitor should not have been created: %+v", store.monitors)
	}
}

// TestMonitorsAPI_LiteralVarRefRejected_Uptime is the uptime-kind half of
// TestMonitorsAPI_LiteralVarRefRejected_GenericKind: a literal ${NAME} in
// url (or method, or body_contains) must 400 the same way.
func TestMonitorsAPI_LiteralVarRefRejected_Uptime(t *testing.T) {
	store := newFakeMonitorsStore()
	store.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1"}
	api := NewMonitorsAPI(store)

	body := `{"project_id":"p_1","name":"Health","kind":"uptime","url":"${APP_URL}"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/monitors", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
	const want = "URL: variable references are only valid in kissops.yaml"
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("body = %q, want to contain %q", rec.Body.String(), want)
	}
	if len(store.monitors) != 0 {
		t.Fatalf("monitor should not have been created: %+v", store.monitors)
	}
}

func TestMonitorsAPI_Update_KeepsTokenKindProjectCreatedAt(t *testing.T) {
	store := newFakeMonitorsStore()
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store.monitors["mon_1"] = domain.PingMonitor{
		ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "Old", Kind: "cron",
		Token: "tok_secret", ExpectedEvery: 60 * time.Second, GraceWindow: 30 * time.Second,
		CreatedAt: created,
	}
	api := NewMonitorsAPI(store)

	body := `{"name":"New Name","expected_every_seconds":120,"grace_window_seconds":45}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp monitorResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	m := resp.Monitor
	if m.Token != "tok_secret" {
		t.Fatalf("token changed: %q", m.Token)
	}
	if m.Kind != "cron" {
		t.Fatalf("kind changed: %q", m.Kind)
	}
	if m.ProjectID != "p_1" {
		t.Fatalf("project changed: %q", m.ProjectID)
	}
	if !m.CreatedAt.Equal(created) {
		t.Fatalf("created_at changed: %v", m.CreatedAt)
	}
	if m.Name != "New Name" || m.ExpectedEvery != 120*time.Second || m.GraceWindow != 45*time.Second {
		t.Fatalf("mutable fields not updated: %+v", m)
	}
	stored := store.monitors["mon_1"]
	if stored.Name != "New Name" || stored.Token != "tok_secret" {
		t.Fatalf("store not updated correctly: %+v", stored)
	}
}

func TestMonitorsAPI_Update_OtherOrg404(t *testing.T) {
	store := newFakeMonitorsStore()
	store.monitors["mon_1"] = domain.PingMonitor{ID: "mon_1", OrgID: "org_2", ProjectID: "p_1", Name: "Old", Kind: "cron"}
	api := NewMonitorsAPI(store)

	body := `{"name":"New Name"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404 got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMonitorsAPI_Update_KindChange400(t *testing.T) {
	store := newFakeMonitorsStore()
	store.monitors["mon_1"] = domain.PingMonitor{ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "Old", Kind: "cron"}
	api := NewMonitorsAPI(store)

	body := `{"name":"New Name","kind":"uptime","url":"https://x.example.com"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400 got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMonitorsAPI_Update_URLChangeClearsTLSExpiry(t *testing.T) {
	store := newFakeMonitorsStore()
	tlsExp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	store.monitors["mon_1"] = domain.PingMonitor{
		ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "Old", Kind: "uptime",
		URL: "https://a.example.com", TLSExpiresAt: &tlsExp,
	}
	api := NewMonitorsAPI(store)

	body := `{"name":"Old","kind":"uptime","url":"https://b.example.com"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if store.tlsCalls != 1 {
		t.Fatalf("want 1 call to UpdateMonitorTLSExpiry, got %d", store.tlsCalls)
	}
	if store.monitors["mon_1"].TLSExpiresAt != nil {
		t.Fatalf("tls_expires_at not cleared: %v", store.monitors["mon_1"].TLSExpiresAt)
	}
	var resp monitorResp
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Monitor.TLSExpiresAt != nil {
		t.Fatalf("response tls_expires_at not cleared: %v", resp.Monitor.TLSExpiresAt)
	}
}

func TestMonitorsAPI_Update_SameURLKeepsTLSExpiry(t *testing.T) {
	store := newFakeMonitorsStore()
	tlsExp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	store.monitors["mon_1"] = domain.PingMonitor{
		ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "Old", Kind: "uptime",
		URL: "https://a.example.com", TLSExpiresAt: &tlsExp,
	}
	api := NewMonitorsAPI(store)

	body := `{"name":"Old","kind":"uptime","url":"https://a.example.com"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if store.tlsCalls != 0 {
		t.Fatalf("want 0 calls to UpdateMonitorTLSExpiry, got %d", store.tlsCalls)
	}
	stored := store.monitors["mon_1"]
	if stored.TLSExpiresAt == nil || !stored.TLSExpiresAt.Equal(tlsExp) {
		t.Fatalf("tls_expires_at changed: %v", stored.TLSExpiresAt)
	}
	var resp monitorResp
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Monitor.TLSExpiresAt == nil || !resp.Monitor.TLSExpiresAt.Equal(tlsExp) {
		t.Fatalf("response tls_expires_at changed: %v", resp.Monitor.TLSExpiresAt)
	}
}

// TestMonitorsAPI_Update_ConfigOmittedKeepsSentReplaces covers the one
// asymmetry Update has (see the doc comment on Update): every other field
// resets to its request value, but config is carried forward from the
// existing monitor when a PUT omits it, and replaced wholesale — old keys
// dropped, not merged — when a PUT does send one.
func TestMonitorsAPI_Update_ConfigOmittedKeepsSentReplaces(t *testing.T) {
	store := newFakeMonitorsStore()
	store.monitors["mon_1"] = domain.PingMonitor{
		ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "db", Kind: "tcp",
		Config: map[string]string{"host": "old.internal:1111", "leftover": "stale"},
	}
	api := NewMonitorsAPI(store)

	// A PUT that only renames the monitor must not wipe its config (or
	// re-validate the tcp kind's required "host" against an empty map).
	body := `{"name":"db-renamed"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Update(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("omit-config status %d: %s", rec.Code, rec.Body.String())
	}
	if got := store.monitors["mon_1"].Config["host"]; got != "old.internal:1111" {
		t.Fatalf("config not carried forward: %+v", store.monitors["mon_1"].Config)
	}

	// A PUT that DOES send config replaces it wholesale: the stale
	// "leftover" key must not survive merged in.
	body = `{"name":"db-renamed","config":{"host":"new.internal:2222"}}`
	req = httptest.NewRequest(http.MethodPut, "/api/v1/monitors/mon_1", bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_1")
	rec = httptest.NewRecorder()
	api.Update(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("replace-config status %d: %s", rec.Code, rec.Body.String())
	}
	got := store.monitors["mon_1"].Config
	if got["host"] != "new.internal:2222" {
		t.Fatalf("config not replaced: %+v", got)
	}
	if _, ok := got["leftover"]; ok {
		t.Fatalf("stale config key survived a wholesale replace: %+v", got)
	}
}

func TestMonitorsAPI_Delete_HiddenProject404(t *testing.T) {
	store := newFakeMonitorsStore()
	store.monitors["mon_1"] = domain.PingMonitor{ID: "mon_1", OrgID: "org_1", ProjectID: "p_1", Name: "Old", Kind: "cron"}
	api := NewMonitorsAPI(store)

	ctx := hiddenFrom(authedCtx(context.Background()), "p_other")
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/monitors/mon_1", nil).WithContext(ctx)
	req.SetPathValue("id", "mon_1")
	rec := httptest.NewRecorder()
	api.Delete(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404 got %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := store.monitors["mon_1"]; !ok {
		t.Fatalf("monitor should not have been deleted")
	}
}

func TestMonitorsAPI_Delete_Unknown404(t *testing.T) {
	store := newFakeMonitorsStore()
	api := NewMonitorsAPI(store)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/monitors/mon_missing", nil).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", "mon_missing")
	rec := httptest.NewRecorder()
	api.Delete(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404 got %d: %s", rec.Code, rec.Body.String())
	}
}

// An SLO target is only useful if it can be set without reaching for SQL. It
// is also the one monitor field where a wrong value is quietly misleading
// rather than loudly broken — 101% is never met, 0 reads as "no target" — so
// the API bounds it.
func TestMonitorBodySLOTarget(t *testing.T) {
	pct := func(f float64) *float64 { return &f }
	cases := []struct {
		name    string
		target  *float64
		wantErr string
	}{
		{"absent is fine", nil, ""},
		{"99.95 is the point of the feature", pct(99.95), ""},
		{"100 is allowed, if optimistic", pct(100), ""},
		{"over 100 is unreachable", pct(100.5), "slo_target must be between 0 and 100"},
		{"zero means no target, not an impossible one", pct(0), "slo_target must be between 0 and 100"},
		{"negative is nonsense", pct(-1), "slo_target must be between 0 and 100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := monitorBody{Name: "api", Kind: "uptime", URL: "https://example.test/", SLOTarget: tc.target}
			err := b.normalize()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("normalize() = %v, want nil", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("normalize() = %v, want an error containing %q", err, tc.wantErr)
			}
			if tc.wantErr == "" && tc.target != nil {
				if got := b.uptimeMonitor(); got.SLOTarget == nil || *got.SLOTarget != *tc.target {
					t.Fatalf("uptimeMonitor().SLOTarget = %v, want %v", got.SLOTarget, *tc.target)
				}
			}
		})
	}
}
