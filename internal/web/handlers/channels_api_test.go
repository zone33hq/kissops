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

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/domain"
)

// fakeChannelsAPIStore is a minimal ChannelsAPIStore for the channels JSON
// API tests. org.Plan defaults to starter — a plan that fails
// plan.CanManagedTelco — so TestChannelsAPI_TelcoRequiresPlan needs no setup.
type fakeChannelsAPIStore struct {
	org      domain.Org
	channels map[domain.NotificationChannelID]domain.NotificationChannel
}

func newFakeChannelsAPIStore() *fakeChannelsAPIStore {
	return &fakeChannelsAPIStore{
		org:      domain.Org{ID: "org_1", Name: "Acme", Plan: "saas_starter"},
		channels: map[domain.NotificationChannelID]domain.NotificationChannel{},
	}
}

func (f *fakeChannelsAPIStore) CreateNotificationChannel(_ context.Context, c *domain.NotificationChannel) error {
	f.channels[c.ID] = *c
	return nil
}

func (f *fakeChannelsAPIStore) ListNotificationChannels(_ context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error) {
	var out []domain.NotificationChannel
	for _, c := range f.channels {
		if c.OrgID == orgID {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeChannelsAPIStore) GetNotificationChannel(_ context.Context, orgID domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error) {
	c, ok := f.channels[id]
	if !ok || c.OrgID != orgID {
		return nil, domain.ErrNotFound
	}
	cp := c
	return &cp, nil
}

func (f *fakeChannelsAPIStore) DeleteNotificationChannel(_ context.Context, orgID domain.OrgID, id domain.NotificationChannelID) error {
	c, ok := f.channels[id]
	if !ok || c.OrgID != orgID {
		return domain.ErrNotFound
	}
	delete(f.channels, id)
	return nil
}

func (f *fakeChannelsAPIStore) GetOrg(_ context.Context, id domain.OrgID) (*domain.Org, error) {
	if id != f.org.ID {
		return nil, domain.ErrNotFound
	}
	cp := f.org
	return &cp, nil
}

func newChannelsAPITest() (*ChannelsAPI, *fakeChannelsAPIStore) {
	store := newFakeChannelsAPIStore()
	return NewChannelsAPI(store), store
}

func postChannel(api *ChannelsAPI, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/channels", bytes.NewBufferString(body)).
		WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.Create(rec, req)
	return rec
}

func listChannelsAPI(api *ChannelsAPI) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/channels", nil).
		WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	api.List(rec, req)
	return rec
}

func deleteChannelAPI(api *ChannelsAPI, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/channels/"+id, nil).
		WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	api.Delete(rec, req)
	return rec
}

type createChannelResponse struct {
	Channel struct {
		ID          string `json:"ID"`
		Name        string `json:"Name"`
		Kind        string `json:"Kind"`
		Destination string `json:"Destination"`
	} `json:"channel"`
}

func TestChannelsAPI_CreateEmail(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"ops-email","kind":"email","to_address":"ops@example.com"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Config") {
		t.Fatalf("response leaks Config: %s", rec.Body.String())
	}
	var out createChannelResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Channel.Kind != "email" || out.Channel.Destination != "ops@example.com" {
		t.Fatalf("channel: %+v", out.Channel)
	}
	if len(store.channels) != 1 {
		t.Fatalf("expected 1 channel stored, got %d", len(store.channels))
	}
	for _, c := range store.channels {
		if c.Config["to_address"] != "ops@example.com" {
			t.Fatalf("stored config: %+v", c.Config)
		}
	}
}

// TestChannelsAPI_CreateSlackPresetFillsTemplate covers the "request left it
// blank" side of buildChannelConfig's request-wins-unless-blank merge: the
// request supplies no method/headers/body_template at all, so the slack
// preset fills all three — not because presets always win (they don't, see
// TestChannelsAPI_CreateNtfyExplicitBodyAndHeadersWinOverPreset below;
// presets are a starting point, not a lock), but because there is nothing from the request to
// prefer here.
func TestChannelsAPI_CreateSlackPresetFillsTemplate(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"slack-ops","kind":"webhook","preset":"slack","url":"https://hooks.slack.com/services/T000/B000/SECRETTOKEN"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var out createChannelResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Channel.Destination != "slack (hooks.slack.com)" {
		t.Fatalf("destination: want %q, got %q", "slack (hooks.slack.com)", out.Channel.Destination)
	}
	if strings.Contains(rec.Body.String(), "SECRETTOKEN") {
		t.Fatalf("response leaks webhook secret: %s", rec.Body.String())
	}
	if len(store.channels) != 1 {
		t.Fatalf("expected 1 channel stored, got %d", len(store.channels))
	}
	for _, c := range store.channels {
		if c.Config["preset_id"] != "slack" {
			t.Errorf("preset_id: want slack, got %q", c.Config["preset_id"])
		}
		if c.Config["method"] != "POST" {
			t.Errorf("method: want POST, got %q", c.Config["method"])
		}
		if c.Config["url_template"] != "https://hooks.slack.com/services/T000/B000/SECRETTOKEN" {
			t.Errorf("url_template: got %q", c.Config["url_template"])
		}
		wantBody := `{"text": {{printf "*[%s]* %s\n%s\n%s" .Alert.Severity .Alert.Title .Alert.Summary .Alert.Link | json}}}`
		if c.Config["body_template"] != wantBody {
			t.Errorf("body_template: got %q", c.Config["body_template"])
		}
		if c.Config["headers_json"] != `[{"key":"Content-Type","value":"application/json"}]` {
			t.Errorf("headers_json: got %q", c.Config["headers_json"])
		}
	}
}

// TestChannelsAPI_CreateNtfyExplicitBodyAndHeadersWinOverPreset mirrors
// TestChannels_CreateExplicitBodyAndHeadersWinOverPreset (channels_test.go)
// for the JSON API: ntfy defines both a body_template and a headers list,
// but an explicit body_template and an explicit headers array in the
// request win over the preset's own — presets are a starting point, not a
// lock.
// Headers are replaced as a whole list: the one submitted header is what's
// stored, not ntfy's four plus it.
func TestChannelsAPI_CreateNtfyExplicitBodyAndHeadersWinOverPreset(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"ops","kind":"webhook","preset":"ntfy","params":{"server":"https://ntfy.sh","topic":"ops","token":"tk"},"body_template":"custom body","headers":[{"key":"X-Custom","value":"edited"}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.channels) != 1 {
		t.Fatalf("expected 1 channel stored, got %d", len(store.channels))
	}
	for _, c := range store.channels {
		if c.Config["body_template"] != "custom body" {
			t.Errorf("body_template: want %q, got %q", "custom body", c.Config["body_template"])
		}
		wantHeaders := []notifiers.HeaderKV{{Key: "X-Custom", Value: "edited"}}
		gotHeaders := notifiers.DecodeHeaders(c.Config["headers_json"])
		if len(gotHeaders) != len(wantHeaders) || gotHeaders[0] != wantHeaders[0] {
			t.Errorf("headers: want exactly %+v, got %+v", wantHeaders, gotHeaders)
		}
	}
}

// TestChannelsAPI_UnknownPreset400 covers the fix-round-1 finding: an
// unrecognised preset must be refused up front, not silently downgraded to
// "custom" (notifiers.PresetByID's fallback for the HTML form, which is not
// appropriate here — a client with a typo'd preset would otherwise get a 201
// and a channel that only fails once an alert actually fires). Match is
// exact: no trimming, no case-folding — a wrong-case preset is a client bug
// that must surface as a 400.
func TestChannelsAPI_UnknownPreset400(t *testing.T) {
	for _, preset := range []string{"Slak", "Slack", " slack", "pagerduty"} {
		t.Run(preset, func(t *testing.T) {
			api, store := newChannelsAPITest()
			body, err := json.Marshal(map[string]string{
				"name":   "x",
				"kind":   "webhook",
				"preset": preset,
				"url":    "https://example.com/hook",
			})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			rec := postChannel(api, string(body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("preset %q: status want 400, got %d: %s", preset, rec.Code, rec.Body.String())
			}
			if len(store.channels) != 0 {
				t.Fatalf("preset %q: no channel should have been stored, got %d", preset, len(store.channels))
			}
		})
	}
}

// TestChannelsAPI_EmptyPresetCreatesCustomWebhook proves the fix doesn't
// break the "no preset at all" path: an omitted preset still resolves to
// "custom" and creates the channel from the request's own method/headers/
// body_template, exactly as before.
func TestChannelsAPI_EmptyPresetCreatesCustomWebhook(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"custom-hook","kind":"webhook","url":"https://example.com/hook","method":"POST","body_template":"{}"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.channels) != 1 {
		t.Fatalf("expected 1 channel stored, got %d", len(store.channels))
	}
	for _, c := range store.channels {
		if c.Config["preset_id"] != "custom" {
			t.Errorf("preset_id: want custom, got %q", c.Config["preset_id"])
		}
		if c.Config["method"] != "POST" {
			t.Errorf("method: want POST, got %q", c.Config["method"])
		}
		if c.Config["body_template"] != "{}" {
			t.Errorf("body_template: want {}, got %q", c.Config["body_template"])
		}
	}
}

// TestChannelsAPI_CreateTelegramPresetWithParams proves a url_fixed preset
// (telegram) is accepted through the API — its params build the config via
// the same buildChannelConfig path the HTML form uses — and that no "url" is
// required since the preset renders its own.
func TestChannelsAPI_CreateTelegramPresetWithParams(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"tg","kind":"webhook","preset":"telegram","params":{"token":"123:secret","chat_id":"-100"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.channels) != 1 {
		t.Fatalf("expected 1 channel stored, got %d", len(store.channels))
	}
	for _, c := range store.channels {
		if c.Config["preset_id"] != "telegram" {
			t.Errorf("preset_id: want telegram, got %q", c.Config["preset_id"])
		}
		if c.Config["param_token"] != "123:secret" {
			t.Errorf("param_token: got %q", c.Config["param_token"])
		}
		if c.Config["param_chat_id"] != "-100" {
			t.Errorf("param_chat_id: got %q", c.Config["param_chat_id"])
		}
		if c.Config["url_template"] == "" {
			t.Error("url_template should be filled from the preset's fixed template")
		}
	}
}

// TestChannelsAPI_CreateTelegramMissingRequiredParam400 proves a missing
// required param (chat_id) is refused before the channel is stored.
func TestChannelsAPI_CreateTelegramMissingRequiredParam400(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"tg","kind":"webhook","preset":"telegram","params":{"token":"123:secret"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Chat id") {
		t.Errorf("expected error naming the missing param, got %s", rec.Body.String())
	}
	if len(store.channels) != 0 {
		t.Fatalf("no channel should have been stored, got %d", len(store.channels))
	}
}

// TestChannelsAPI_ListMasksPresetParams verifies the list endpoint exposes
// "preset" and a masked "params" map: the secret token is redacted, the
// non-secret chat_id passes through, matching notifiers.MaskConfig's rules.
// It also covers the destination field: a url_fixed preset (telegram) must
// hide the host too — not just the params — while a pasted-URL preset
// (slack) still shows its host, exactly as before.
func TestChannelsAPI_ListMasksPresetParams(t *testing.T) {
	api, store := newChannelsAPITest()
	store.channels["ch_tg"] = domain.NotificationChannel{
		ID: "ch_tg", OrgID: "org_1", Name: "tg", Kind: domain.NotifyWebhook,
		Config: map[string]string{
			"preset_id":     "telegram",
			"url_template":  "https://api.telegram.org/bot{{.Params.token}}/sendMessage",
			"param_token":   "123:secret",
			"param_chat_id": "-100",
		},
		CreatedAt: time.Now(),
	}
	store.channels["ch_slack"] = domain.NotificationChannel{
		ID: "ch_slack", OrgID: "org_1", Name: "slack-ops", Kind: domain.NotifyWebhook,
		Config: map[string]string{
			"preset_id":    "slack",
			"url_template": "https://hooks.slack.com/services/T000/B000/SECRETTOKEN",
		},
		CreatedAt: time.Now(),
	}
	rec := listChannelsAPI(api)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "123:secret") {
		t.Errorf("response leaks the raw token: %s", body)
	}
	if strings.Contains(body, "api.telegram.org") {
		t.Errorf("url_fixed destination leaks the host: %s", body)
	}
	for _, want := range []string{
		`"preset":"telegram"`, `"chat_id":"-100"`,
		`"Destination":"telegram (••••)"`,
		`"Destination":"slack (hooks.slack.com)"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected %s in body: %s", want, body)
		}
	}
}

func TestChannelsAPI_UnknownKind400(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"x","kind":"bogus"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.channels) != 0 {
		t.Fatalf("no channel should have been stored, got %d", len(store.channels))
	}
}

func TestChannelsAPI_InvalidEmail400(t *testing.T) {
	api, store := newChannelsAPITest()
	rec := postChannel(api, `{"name":"x","kind":"email","to_address":"not-an-email"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.channels) != 0 {
		t.Fatalf("no channel should have been stored, got %d", len(store.channels))
	}
}

func TestChannelsAPI_TelcoRequiresPlan(t *testing.T) {
	api, store := newChannelsAPITest() // org.Plan = saas_starter: no managed telco
	rec := postChannel(api, `{"name":"x","kind":"sms","phone":"+33612345678"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status: want 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.channels) != 0 {
		t.Fatalf("no channel should have been stored, got %d", len(store.channels))
	}
}

func TestChannelsAPI_ListRedactsWebhookSecrets(t *testing.T) {
	api, store := newChannelsAPITest()
	store.channels["ch_wh"] = domain.NotificationChannel{
		ID: "ch_wh", OrgID: "org_1", Name: "slack-ops", Kind: domain.NotifyWebhook,
		Config: map[string]string{
			"preset_id":     "slack",
			"method":        "POST",
			"url_template":  "https://hooks.slack.com/services/T000/B000/SECRETTOKEN?x=1",
			"headers_json":  `[{"Key":"Authorization","Value":"Bearer supersecret"}]`,
			"body_template": `{"text":"hi"}`,
		},
		CreatedAt: time.Now(),
	}
	rec := listChannelsAPI(api)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"SECRETTOKEN", "supersecret", "Authorization", "Bearer", "x=1", "/services/T000"} {
		if strings.Contains(body, secret) {
			t.Errorf("response leaks %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, `"Destination":"slack (hooks.slack.com)"`) {
		t.Errorf("expected redacted destination in body: %s", body)
	}
}

func TestChannelsAPI_DeleteUnknown404(t *testing.T) {
	api, _ := newChannelsAPITest()
	rec := deleteChannelAPI(api, "ch_missing")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: want 404, got %d: %s", rec.Code, rec.Body.String())
	}
}
