// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/plan"
)

// ChannelsAPIStore is the narrow store the channels JSON API needs.
type ChannelsAPIStore interface {
	CreateNotificationChannel(ctx context.Context, c *domain.NotificationChannel) error
	ListNotificationChannels(ctx context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error)
	GetNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error)
	DeleteNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) error
	GetOrg(ctx context.Context, id domain.OrgID) (*domain.Org, error)
}

type ChannelsAPI struct{ meta ChannelsAPIStore }

func NewChannelsAPI(meta ChannelsAPIStore) *ChannelsAPI { return &ChannelsAPI{meta: meta} }

// channelListItem is the redacted, on-the-wire shape of a notification
// channel. Never Config: a webhook channel's Config carries the full
// destination URL (query, path — often a Slack/Discord secret token) and any
// custom headers, and an sms/voice channel's Config carries the full E.164
// number. Field names stay capitalised with no json tags, matching the
// monitors API convention (ch["ID"], ch["Name"], ch["Kind"]) — except Preset and Params, tagged lowercase to match the
// create request's own "preset"/"params" keys; Params is already masked via
// notifiers.MaskConfig, so it is safe on this otherwise-Config-free shape.
type channelListItem struct {
	ID          domain.NotificationChannelID
	Name        string
	Kind        domain.NotificationKind
	CreatedAt   time.Time
	DisabledAt  *time.Time
	Destination string
	Preset      string            `json:"preset,omitempty"`
	Params      map[string]string `json:"params,omitempty"`
}

func channelToJSON(ch domain.NotificationChannel) channelListItem {
	item := channelListItem{
		ID:          ch.ID,
		Name:        ch.Name,
		Kind:        ch.Kind,
		CreatedAt:   ch.CreatedAt,
		DisabledAt:  ch.DisabledAt,
		Destination: redactedDestination(ch),
	}
	if ch.Kind == domain.NotifyWebhook {
		presetID := ch.Config["preset_id"]
		if presetID == "" {
			presetID = "custom"
		}
		item.Preset = presetID
		preset := notifiers.PresetByID(presetID)
		if len(preset.Params) > 0 {
			item.Params = notifiers.ParamsFromConfig(notifiers.MaskConfig(preset, ch.Config))
		}
	}
	return item
}

// redactedDestination is the JSON API's one-liner for a channel's target —
// deliberately less detailed than channelDestination (channels.go, used by
// the HTML list, which shows the full webhook URL). Here a webhook channel
// shows its preset name plus the destination URL's host only; a phone
// channel shows just its last 4 digits.
func redactedDestination(ch domain.NotificationChannel) string {
	switch ch.Kind {
	case domain.NotifyEmail:
		return ch.Config["to_address"]
	case domain.NotifyWebhook:
		return redactedWebhookDestination(ch.Config)
	case domain.NotifySMS, domain.NotifyVoice:
		return redactedPhoneDestination(ch.Config["phone"])
	}
	return ""
}

func redactedWebhookDestination(cfg map[string]string) string {
	presetID := cfg["preset_id"]
	if presetID == "" {
		presetID = "custom"
	}
	preset := notifiers.PresetByID(presetID)
	if preset.URLFixed {
		// The preset's own URL embeds a secret param (e.g. Telegram's bot
		// token) — even the host isn't safe to show verbatim once that
		// param is rendered in, so hide it same as the HTML list does.
		return presetID + " (••••)"
	}
	raw := cfg["url_template"]
	if raw == "" {
		raw = cfg["url"] // legacy rows predating url_template
	}
	host := ""
	if u, err := url.Parse(raw); err == nil {
		host = u.Host
	}
	return presetID + " (" + host + ")"
}

// redactedPhoneDestination keeps only the last 4 digits of a managed
// sms/voice channel's phone number.
func redactedPhoneDestination(phone string) string {
	if len(phone) <= 4 {
		return strings.Repeat("*", len(phone))
	}
	return "***" + phone[len(phone)-4:]
}

// List: GET /api/v1/channels.
func (a *ChannelsAPI) List(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	list, err := a.meta.ListNotificationChannels(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]channelListItem, 0, len(list))
	for _, ch := range list {
		out = append(out, channelToJSON(ch))
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": out})
}

// webhookHeaderJSON is one request-body header for a webhook channel.
type webhookHeaderJSON struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// createChannelRequest is the POST /api/v1/channels body.
type createChannelRequest struct {
	Name         string              `json:"name"`
	Kind         string              `json:"kind"`
	ToAddress    string              `json:"to_address"`
	Preset       string              `json:"preset"`
	URL          string              `json:"url"`
	Method       string              `json:"method"`
	Headers      []webhookHeaderJSON `json:"headers"`
	BodyTemplate string              `json:"body_template"`
	Phone        string              `json:"phone"`
	Params       map[string]string   `json:"params,omitempty"`
}

// knownPresetIDs lists the ids notifiers.Presets() currently serves, for the
// 400 error when Create is given one it doesn't recognise.
func knownPresetIDs() []string {
	ps := notifiers.Presets()
	ids := make([]string, len(ps))
	for i, p := range ps {
		ids[i] = p.ID
	}
	return ids
}

// Create: POST /api/v1/channels. For kind webhook, url is taken directly
// from the request for a pasted-URL preset; a url_fixed preset (e.g.
// telegram) builds its own URL from Params instead and ignores url. The
// request-wins-unless-blank merge for method/headers/body_template — a
// request value beats the preset's, the preset only fills in what's left
// blank — is buildChannelConfig's job (channels.go), shared verbatim with
// the HTML form's Create; not reapplied here.
func (a *ChannelsAPI) Create(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	var req createChannelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "missing name")
		return
	}
	kind := domain.NotificationKind(strings.TrimSpace(req.Kind))

	in := channelInput{
		ToAddress: strings.TrimSpace(req.ToAddress),
		Phone:     strings.TrimSpace(req.Phone),
	}
	if kind == domain.NotifyWebhook {
		if req.Preset != "" && !slices.Contains(knownPresetIDs(), req.Preset) {
			// notifiers.PresetByID falls back to "custom" for an unknown id —
			// right for the HTML form (a stale/removed preset shouldn't break
			// an existing channel), wrong here: a typo'd preset would
			// otherwise get a 201 and silently become a bodyless custom
			// webhook that only fails once an alert actually fires. Exact
			// match on purpose — no trimming or case-folding, a wrong-case
			// preset is a client bug that must surface now.
			writeJSONError(w, http.StatusBadRequest, "unknown preset; known presets: "+strings.Join(knownPresetIDs(), ", "))
			return
		}
		// Resolved (never blank — PresetByID falls back to "custom") so
		// cfg["preset_id"] is never stored empty; buildChannelConfig
		// applies the request-wins-unless-blank merge for method/headers/
		// body_template itself, from this same resolved preset, so it is
		// not duplicated here.
		preset := notifiers.PresetByID(req.Preset)

		headers := make([]notifiers.HeaderKV, 0, len(req.Headers))
		for _, hdr := range req.Headers {
			headers = append(headers, notifiers.HeaderKV{Key: hdr.Key, Value: hdr.Value})
		}

		in.PresetID = preset.ID
		in.URLTemplate = req.URL
		in.Method = req.Method
		in.Headers = headers
		in.BodyTemplate = req.BodyTemplate
		in.Params = req.Params
	}

	var org *domain.Org
	if kind == domain.NotifySMS || kind == domain.NotifyVoice {
		org, _ = a.meta.GetOrg(r.Context(), orgID)
	}

	cfg, status, err := buildChannelConfig(r.Context(), kind, in, org)
	if err != nil {
		if errors.Is(err, errPlanRequired) {
			plan.WriteUpgradeRequired(w, r, "managed "+string(kind))
			return
		}
		writeJSONError(w, status, err.Error())
		return
	}

	ch := &domain.NotificationChannel{
		ID:        domain.NotificationChannelID("ch_" + randID(12)),
		OrgID:     orgID,
		Name:      name,
		Kind:      kind,
		Config:    cfg,
		CreatedAt: time.Now().UTC(),
	}
	if err := a.meta.CreateNotificationChannel(r.Context(), ch); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"channel": channelToJSON(*ch)})
}

// Delete: DELETE /api/v1/channels/{id}.
func (a *ChannelsAPI) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := domain.NotificationChannelID(r.PathValue("id"))
	if _, err := a.meta.GetNotificationChannel(r.Context(), orgID, id); err != nil {
		writeJSONError(w, http.StatusNotFound, "channel not found")
		return
	}
	if err := a.meta.DeleteNotificationChannel(r.Context(), orgID, id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
