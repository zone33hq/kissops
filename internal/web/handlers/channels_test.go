// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
	"github.com/zone33hq/kissops/internal/web"
)

// fakeChannelsMeta is an in-memory ChannelsMetaStore for tests.
type fakeChannelsMeta struct {
	mu       sync.Mutex
	channels map[domain.NotificationChannelID]*domain.NotificationChannel
	policies map[domain.EscalationPolicyID]*domain.EscalationPolicy

	createCalls []domain.NotificationChannelID
	deleteCalls []domain.NotificationChannelID
}

func newFakeChannelsMeta() *fakeChannelsMeta {
	return &fakeChannelsMeta{
		channels: make(map[domain.NotificationChannelID]*domain.NotificationChannel),
		policies: make(map[domain.EscalationPolicyID]*domain.EscalationPolicy),
	}
}

func (f *fakeChannelsMeta) CreateNotificationChannel(_ context.Context, c *domain.NotificationChannel) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *c
	f.channels[c.ID] = &cp
	f.createCalls = append(f.createCalls, c.ID)
	return nil
}

func (f *fakeChannelsMeta) ListNotificationChannels(_ context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.NotificationChannel
	for _, c := range f.channels {
		if c.OrgID == orgID {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (f *fakeChannelsMeta) GetNotificationChannel(_ context.Context, orgID domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.channels[id]
	if !ok || c.OrgID != orgID {
		return nil, domain.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (f *fakeChannelsMeta) GetOrg(_ context.Context, id domain.OrgID) (*domain.Org, error) {
	return &domain.Org{ID: id, Name: "test", Plan: "self_hosted"}, nil
}

func (f *fakeChannelsMeta) DeleteNotificationChannel(_ context.Context, orgID domain.OrgID, id domain.NotificationChannelID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.channels[id]
	if !ok || c.OrgID != orgID {
		return domain.ErrNotFound
	}
	delete(f.channels, id)
	f.deleteCalls = append(f.deleteCalls, id)
	return nil
}

func (f *fakeChannelsMeta) ListEscalationPolicies(_ context.Context, orgID domain.OrgID) ([]domain.EscalationPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.EscalationPolicy
	for _, p := range f.policies {
		if p.OrgID == orgID {
			out = append(out, *p)
		}
	}
	return out, nil
}

// helpers

func (f *fakeChannelsMeta) addChannel(orgID domain.OrgID, id domain.NotificationChannelID, name string, kind domain.NotificationKind) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.channels[id] = &domain.NotificationChannel{
		ID: id, OrgID: orgID, Name: name, Kind: kind,
		Config: map[string]string{}, CreatedAt: time.Now(),
	}
}

func (f *fakeChannelsMeta) addPolicy(p *domain.EscalationPolicy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *p
	f.policies[p.ID] = &cp
}

// channelsTestCtx returns a context with user u_admin in org_1.
func channelsTestCtx() context.Context {
	ctx := auth.WithUserForTest(context.Background(), "u_admin")
	ctx = auth.WithActiveOrgForTest(ctx, "org_1")
	return ctx
}

// buildTestChannelsTemplates returns inline templates sufficient for testing.
func buildTestChannelsTemplates() map[string]*template.Template {
	const baseHTML = `{{define "base"}}<!DOCTYPE html><html><body>{{block "content" .}}{{end}}</body></html>{{end}}`

	funcs := template.FuncMap{
		"gt":     func(a, b int) bool { return a > b },
		"printf": func(f string, a ...interface{}) string { return "" },
		"index": func(m map[string]string, k string) string {
			if m == nil {
				return ""
			}
			return m[k]
		},
	}

	const listHTML = `{{define "title"}}Channels{{end}}
{{define "content"}}
<th>Used in</th>
{{range .Channels}}
<tr>
  <td class="name">{{.Name}}</td>
  <td class="kind">{{.Kind}}</td>
  <td class="used-in">{{.UsedInPolicies}}</td>
</tr>
{{else}}
<tr><td colspan="5">No channels yet.</td></tr>
{{end}}
{{end}}
{{template "base" .}}`

	t, _ := template.New("").Funcs(funcs).Parse(baseHTML)
	t, _ = t.Parse(listHTML)
	return map[string]*template.Template{"channels_list": t}
}

func buildChannelsHandler(meta *fakeChannelsMeta) *ChannelsHandler {
	return NewChannelsHandler(meta, buildTestChannelsTemplates())
}

// --- Tests ---

// TestChannels_CreateDoesNotMutateAnyPolicy verifies that creating a channel
// does NOT auto-attach itself to any policy (the old Phase A footgun is gone).
func TestChannels_CreateDoesNotMutateAnyPolicy(t *testing.T) {
	meta := newFakeChannelsMeta()
	// Pre-seed a default policy with no channels.
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_default", OrgID: "org_1", Name: "default", IsDefault: true,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
		CreatedAt: time.Now(),
	})

	h := buildChannelsHandler(meta)

	form := url.Values{}
	form.Set("name", "ops-email")
	form.Set("kind", "email")
	form.Set("to_address", "ops@example.com")

	req := httptest.NewRequest(http.MethodPost, "/channels", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(channelsTestCtx())
	w := httptest.NewRecorder()
	h.Create(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("want 303 redirect, got %d; body=%s", w.Code, w.Body.String())
	}

	// Channel was created.
	if len(meta.createCalls) != 1 {
		t.Fatalf("expected 1 channel create, got %d", len(meta.createCalls))
	}

	// The policy's stages must be unchanged — no channel IDs added.
	pol := meta.policies["pol_default"]
	if len(pol.Stages[0].ChannelIDs) != 0 {
		t.Errorf("policy stage[0] should have 0 channel IDs after create, got %v", pol.Stages[0].ChannelIDs)
	}
}

// TestChannels_ListShowsUsedInCount verifies the "Used in" column counts
// unique policies (not total stage-references) per channel.
func TestChannels_ListShowsUsedInCount(t *testing.T) {
	meta := newFakeChannelsMeta()
	meta.addChannel("org_1", "ch_a", "alpha", domain.NotifyWebhook)
	meta.addChannel("org_1", "ch_b", "beta", domain.NotifyEmail)

	// pol_1 references ch_a in stage 0 AND stage 1 (same policy → counts as 1).
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_1", OrgID: "org_1", Name: "policy-one", IsDefault: true,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{"ch_a"}},
			{DelaySeconds: 300, ChannelIDs: []domain.NotificationChannelID{"ch_a"}},
		},
		CreatedAt: time.Now(),
	})
	// pol_2 references ch_a in stage 0 and ch_b in stage 1.
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_2", OrgID: "org_1", Name: "policy-two", IsDefault: false,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{"ch_a", "ch_b"}},
		},
		CreatedAt: time.Now(),
	})

	// Expected: ch_a → 2 unique policies, ch_b → 1 unique policy.

	h := buildChannelsHandler(meta)
	req := httptest.NewRequest(http.MethodGet, "/channels", nil).WithContext(channelsTestCtx())
	w := httptest.NewRecorder()
	h.List(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d; body=%s", w.Code, w.Body.String())
	}

	// Parse views from the template data by inspecting the rendered body.
	// The inline template renders <td class="used-in">N</td> per channel.
	body := w.Body.String()

	// We expect both "2" (ch_a in 2 policies) and "1" (ch_b in 1 policy).
	// The exact order depends on map iteration; check both are present.
	if !strings.Contains(body, ">2<") {
		t.Errorf("expected UsedInPolicies=2 for ch_a in body; body=%s", body)
	}
	if !strings.Contains(body, ">1<") {
		t.Errorf("expected UsedInPolicies=1 for ch_b in body; body=%s", body)
	}
}

// TestChannels_DeleteAllowsDangling verifies that deleting a channel that's
// referenced by a policy does NOT mutate the policy — the dangling ID is left
// in place for the escalator to handle gracefully at runtime.
func TestChannels_DeleteAllowsDangling(t *testing.T) {
	meta := newFakeChannelsMeta()
	meta.addChannel("org_1", "ch_gone", "will-be-deleted", domain.NotifyWebhook)

	// Policy explicitly references ch_gone.
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_default", OrgID: "org_1", Name: "default", IsDefault: true,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, ChannelIDs: []domain.NotificationChannelID{"ch_gone"}},
		},
		CreatedAt: time.Now(),
	})

	h := buildChannelsHandler(meta)
	req := httptest.NewRequest(http.MethodPost, "/channels/ch_gone/delete", nil).WithContext(channelsTestCtx())
	req.SetPathValue("id", "ch_gone")
	w := httptest.NewRecorder()
	h.Delete(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("want 303, got %d; body=%s", w.Code, w.Body.String())
	}

	// Channel is gone.
	if _, ok := meta.channels["ch_gone"]; ok {
		t.Error("channel should have been deleted")
	}

	// Policy is UNCHANGED — ch_gone still dangles in stage[0].
	pol := meta.policies["pol_default"]
	if len(pol.Stages[0].ChannelIDs) != 1 || pol.Stages[0].ChannelIDs[0] != "ch_gone" {
		t.Errorf("policy stage[0] should still reference ch_gone (dangling); got %v", pol.Stages[0].ChannelIDs)
	}
}

// channelsFixture wraps a real in-memory SQLite store + real parsed
// templates so preset-registry-driven tests (form rendering, config
// building) exercise the exact same code and markup that ships to prod —
// the synthetic templates above are too thin to render channels_form_webhook.
type channelsFixture struct {
	t     *testing.T
	ctx   context.Context
	meta  *sqlstore.MetaStore
	orgID domain.OrgID
}

func newChannelsFixture(t *testing.T) (*ChannelsHandler, *channelsFixture) {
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
	orgID := domain.OrgID("o1")
	if err := meta.CreateOrg(ctx, &domain.Org{ID: orgID, Name: "o1", Plan: "saas_pro", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create org: %v", err)
	}
	h := NewChannelsHandler(meta, tmpl)
	s := &channelsFixture{t: t, ctx: ctx, meta: meta, orgID: orgID}
	return h, s
}

func (s *channelsFixture) authedCtx() context.Context {
	ctx := auth.WithUserForTest(s.ctx, domain.UserID("u_admin"))
	return auth.WithActiveOrgForTest(ctx, s.orgID)
}

// Get dispatches a GET to whichever ChannelsHandler verb serves target, the
// way server.go's mux would.
func (s *channelsFixture) Get(h *ChannelsHandler, target string) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(s.authedCtx())
	rec := httptest.NewRecorder()
	switch {
	case strings.HasPrefix(target, "/channels/new"):
		h.NewForm(rec, req)
	case strings.HasPrefix(target, "/channels"):
		h.List(rec, req)
	default:
		s.t.Fatalf("Get: unhandled target %q", target)
	}
	return rec
}

// PostForm submits target as an HTML form POST through ChannelsHandler.Create.
func (s *channelsFixture) PostForm(h *ChannelsHandler, target string, form url.Values) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(s.authedCtx())
	rec := httptest.NewRecorder()
	h.Create(rec, req)
	return rec
}

// OnlyChannel fetches the fixture org's channels and fails unless exactly one
// exists, returning it for assertions.
func (s *channelsFixture) OnlyChannel(t *testing.T) domain.NotificationChannel {
	t.Helper()
	list, err := s.meta.ListNotificationChannels(s.ctx, s.orgID)
	if err != nil {
		t.Fatalf("list channels: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("want 1 channel, got %d: %+v", len(list), list)
	}
	return list[0]
}

// TestChannels_NewFormRendersPresetParams verifies the telegram preset's
// param_token/param_chat_id fields render (token as a password input), the
// hidden preset_id carries "telegram", and — since telegram is url_fixed —
// no url_template field is asked for.
func TestChannels_NewFormRendersPresetParams(t *testing.T) {
	h, s := newChannelsFixture(t)
	rec := s.Get(h, "/channels/new?kind=webhook&preset=telegram")
	body := rec.Body.String()
	for _, want := range []string{`name="param_token"`, `type="password"`, `name="param_chat_id"`, `name="preset_id" value="telegram"`} {
		if !strings.Contains(body, want) {
			t.Errorf("form missing %s; body=%s", want, body)
		}
	}
	if strings.Contains(body, `name="url_template" required`) {
		t.Error("url_fixed preset must not ask for a URL")
	}
}

// TestChannels_CreateStoresParamsAndMasks verifies a webhook channel created
// from a preset with params stores them raw in Config, and the plain-text
// secret never leaks into the rendered channel list.
func TestChannels_CreateStoresParamsAndMasks(t *testing.T) {
	h, s := newChannelsFixture(t)
	form := url.Values{"kind": {"webhook"}, "preset_id": {"telegram"}, "name": {"tg"},
		"param_token": {"123:secret"}, "param_chat_id": {"-100"}}
	s.PostForm(h, "/channels", form)
	ch := s.OnlyChannel(t)
	if ch.Config["param_token"] != "123:secret" || ch.Config["url_template"] == "" {
		t.Fatalf("config = %v", ch.Config)
	}
	list := s.Get(h, "/channels").Body.String()
	if strings.Contains(list, "123:secret") {
		t.Error("secret param leaked into the list")
	}
}

// TestChannels_CreateAppliesPresetDefaultsWhenFormOmitsThem verifies
// buildChannelConfig's request-wins-unless-blank merge on its "the request
// left this blank" side: a minimal create POST (params only — no
// header_key/header_value, no body_template, no method, exactly what the
// brief's own e2e journey posts) must still persist the ntfy preset's own
// method/headers/body_template, not empty ones. Before this merge lived in
// buildChannelConfig, ChannelsHandler.Create (this HTML path) had no
// fallback to the preset at all — only ChannelsAPI.Create (channels_api.go)
// computed it, so the exact same create request produced a channel with
// real ntfy headers via the JSON API but a bodyless, header-less one via
// this form handler.
func TestChannels_CreateAppliesPresetDefaultsWhenFormOmitsThem(t *testing.T) {
	h, s := newChannelsFixture(t)
	form := url.Values{
		"kind":         {"webhook"},
		"preset_id":    {"ntfy"},
		"name":         {"ops"},
		"param_server": {"https://ntfy.sh"},
		"param_topic":  {"ops"},
		"param_token":  {"tk"},
	}
	s.PostForm(h, "/channels", form)
	ch := s.OnlyChannel(t)

	preset := notifiers.PresetByID("ntfy")
	if ch.Config["method"] != preset.Method {
		t.Errorf("method = %q, want the preset's %q", ch.Config["method"], preset.Method)
	}
	if ch.Config["body_template"] != preset.BodyTemplate {
		t.Errorf("body_template = %q, want the preset's %q", ch.Config["body_template"], preset.BodyTemplate)
	}
	gotHeaders := notifiers.DecodeHeaders(ch.Config["headers_json"])
	if len(gotHeaders) != len(preset.Headers) {
		t.Fatalf("headers = %+v, want the preset's %+v", gotHeaders, preset.Headers)
	}
	for i, want := range preset.Headers {
		if gotHeaders[i] != want {
			t.Errorf("header[%d] = %+v, want %+v", i, gotHeaders[i], want)
		}
	}
}

// TestChannels_CreateExplicitBodyAndHeadersWinOverPreset verifies the other
// half of the same merge, and the one the Advanced disclosure actually
// depends on: ntfy defines both a body_template and a headers list, but a
// create that submits its own body_template and its own header list keeps
// exactly those, not the preset's — presets are a starting point, not a
// lock. Headers
// are checked as a whole list, not merged entry-by-entry: submitting one
// header replaces ntfy's four, it doesn't add to them.
func TestChannels_CreateExplicitBodyAndHeadersWinOverPreset(t *testing.T) {
	h, s := newChannelsFixture(t)
	form := url.Values{
		"kind":          {"webhook"},
		"preset_id":     {"ntfy"},
		"name":          {"ops"},
		"param_server":  {"https://ntfy.sh"},
		"param_topic":   {"ops"},
		"param_token":   {"tk"},
		"body_template": {"custom body"},
		"header_key":    {"X-Custom"},
		"header_value":  {"edited"},
	}
	s.PostForm(h, "/channels", form)
	ch := s.OnlyChannel(t)

	if ch.Config["body_template"] != "custom body" {
		t.Errorf("body_template = %q, want the submitted \"custom body\", not ntfy's own", ch.Config["body_template"])
	}
	want := []notifiers.HeaderKV{{Key: "X-Custom", Value: "edited"}}
	gotHeaders := notifiers.DecodeHeaders(ch.Config["headers_json"])
	if len(gotHeaders) != len(want) || gotHeaders[0] != want[0] {
		t.Errorf("headers = %+v, want exactly %+v — the submitted list replaces ntfy's four, not merged with them", gotHeaders, want)
	}
}
