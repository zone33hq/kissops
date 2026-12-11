// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/plan"
)

// ChannelsMetaStore is the narrow interface the channels handler needs.
type ChannelsMetaStore interface {
	CreateNotificationChannel(ctx context.Context, c *domain.NotificationChannel) error
	ListNotificationChannels(ctx context.Context, orgID domain.OrgID) ([]domain.NotificationChannel, error)
	GetNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error)
	DeleteNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) error
	ListEscalationPolicies(ctx context.Context, orgID domain.OrgID) ([]domain.EscalationPolicy, error)
	GetOrg(ctx context.Context, id domain.OrgID) (*domain.Org, error)
}

// ChannelSender is the slice of the notifier registry the Test handler needs.
// alerting.Registry satisfies this; tests can pass a stub.
type ChannelSender interface {
	Send(ctx context.Context, ch domain.NotificationChannel, n alerting.Notification) error
}

type ChannelsHandler struct {
	meta     ChannelsMetaStore
	tmpl     map[string]*template.Template
	notifier ChannelSender
	baseURL  string
}

// NewChannelsHandler keeps the legacy signature for backward compatibility
// with handlers that don't need Send-test. Notifier and BaseURL get attached
// via WithNotifier when the caller has them (server.go does).
func NewChannelsHandler(meta ChannelsMetaStore, tmpl map[string]*template.Template) *ChannelsHandler {
	return &ChannelsHandler{meta: meta, tmpl: tmpl}
}

// WithNotifier wires the alerting.Registry + base URL so the Test handler can
// deliver a synthetic notification. Returns the receiver for chaining.
func (h *ChannelsHandler) WithNotifier(n ChannelSender, baseURL string) *ChannelsHandler {
	h.notifier = n
	h.baseURL = baseURL
	return h
}

// ChannelView wraps a NotificationChannel with derived display data.
type ChannelView struct {
	domain.NotificationChannel
	UsedInPolicies int    // count of distinct policies referencing this channel
	Destination    string // human-readable target line for the table
	PresetLabel    string // for webhook: the preset's friendly label; empty otherwise
}

func (h *ChannelsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())

	channels, _ := h.meta.ListNotificationChannels(r.Context(), orgID)
	policies, _ := h.meta.ListEscalationPolicies(r.Context(), orgID)
	org, _ := h.meta.GetOrg(r.Context(), orgID)

	usage := make(map[domain.NotificationChannelID]map[domain.EscalationPolicyID]struct{})
	for _, pol := range policies {
		for _, stage := range pol.Stages {
			for _, cid := range stage.ChannelIDs {
				if usage[cid] == nil {
					usage[cid] = make(map[domain.EscalationPolicyID]struct{})
				}
				usage[cid][pol.ID] = struct{}{}
			}
		}
	}

	views := make([]ChannelView, 0, len(channels))
	for _, ch := range channels {
		v := ChannelView{
			NotificationChannel: ch,
			UsedInPolicies:      len(usage[ch.ID]),
			Destination:         channelDestination(ch),
		}
		if ch.Kind == domain.NotifyWebhook {
			v.PresetLabel = notifiers.PresetByID(ch.Config["preset_id"]).Label
		}
		views = append(views, v)
	}

	createdID, createdName := "", ""
	if want := r.URL.Query().Get("created"); want != "" {
		for _, v := range views {
			if string(v.ID) == want {
				createdID, createdName = want, v.Name
				break
			}
		}
	}

	data := map[string]any{
		"User":        uid,
		"UserEmail":   email,
		"OrgID":       orgID,
		"Channels":    views,
		"CanTelco":    plan.CanManagedTelco(org),
		"Presets":     notifiers.Presets(),
		"CreatedID":   createdID,
		"CreatedName": createdName,
	}
	tmpl, ok2 := h.tmpl["channels_list"]
	if !ok2 {
		http.Error(w, "template not found: channels_list", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

// NewForm returns the per-kind add-channel partial. Driven by HTMX from the
// kind-card click: GET /channels/new?kind=webhook (or email/sms/voice).
func (h *ChannelsHandler) NewForm(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	org, _ := h.meta.GetOrg(r.Context(), orgID)

	presetID := strings.TrimSpace(r.URL.Query().Get("preset"))
	// Preset ids double as kinds on the cards (kind=slack) so the URL reads
	// like what the user clicked; they are webhook channels underneath.
	if p := notifiers.PresetByID(kind); kind != "" && kind != "custom" && p.ID == kind {
		presetID, kind = kind, string(domain.NotifyWebhook)
	}
	if presetID == "" {
		presetID = "custom"
	}

	switch domain.NotificationKind(kind) {
	case domain.NotifyEmail:
		h.renderPartial(w, "channels_form_simple", map[string]any{
			"Kind":             "email",
			"KindLabel":        "Email",
			"FieldLabel":       "To address",
			"FieldName":        "to_address",
			"FieldPlaceholder": "ops@example.com",
			"Notice":           "",
		})
	case domain.NotifyWebhook:
		preset := notifiers.PresetByID(presetID)
		h.renderPartial(w, "channels_form_webhook", map[string]any{
			"PresetID":     preset.ID,
			"PresetLabel":  preset.Label,
			"Method":       defaultStr(preset.Method, "POST"),
			"URLTemplate":  preset.URLTemplate,
			"Headers":      preset.Headers,
			"BodyTemplate": preset.BodyTemplate,
			"Hint":         preset.Hint,
			"Params":       preset.Params,
			"URLFixed":     preset.URLFixed,
			"Docs":         preset.Docs,
			"Description":  preset.Description,
		})
	case domain.NotifySMS:
		if !plan.CanManagedTelco(org) {
			plan.WriteUpgradeRequired(w, r, "managed SMS")
			return
		}
		h.renderPartial(w, "channels_form_simple", map[string]any{
			"Kind":             "sms",
			"KindLabel":        "SMS",
			"FieldLabel":       "Phone number (E.164)",
			"FieldName":        "phone",
			"FieldPlaceholder": "+33612345678",
			"Notice":           "Managed by KissOPS — sends use your monthly SMS quota.",
		})
	case domain.NotifyVoice:
		if !plan.CanManagedTelco(org) {
			plan.WriteUpgradeRequired(w, r, "managed voice calls")
			return
		}
		h.renderPartial(w, "channels_form_simple", map[string]any{
			"Kind":             "voice",
			"KindLabel":        "Voice call",
			"FieldLabel":       "Phone number (E.164)",
			"FieldName":        "phone",
			"FieldPlaceholder": "+33612345678",
			"Notice":           "Managed by KissOPS — sends use your monthly voice quota. The call plays a TTS message and hangs up.",
		})
	default:
		http.Error(w, "unknown kind", http.StatusBadRequest)
	}
}

func (h *ChannelsHandler) Create(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	kind := domain.NotificationKind(r.FormValue("kind"))

	in := channelInput{
		ToAddress:    strings.TrimSpace(r.FormValue("to_address")),
		PresetID:     strings.TrimSpace(r.FormValue("preset_id")),
		URLTemplate:  strings.TrimSpace(r.FormValue("url_template")),
		Method:       r.FormValue("method"),
		BodyTemplate: r.FormValue("body_template"),
		Phone:        strings.TrimSpace(r.FormValue("phone")),
	}
	if kind == domain.NotifyWebhook {
		// Headers come in as parallel arrays header_key[] / header_value[].
		keys := r.Form["header_key"]
		vals := r.Form["header_value"]
		for i, k := range keys {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			v := ""
			if i < len(vals) {
				v = vals[i]
			}
			in.Headers = append(in.Headers, notifiers.HeaderKV{Key: k, Value: v})
		}
		// Preset params arrive as param_<key> fields (channels_form_webhook's
		// Params block); buildChannelConfig looks them up by key against the
		// resolved preset's own Param list.
		in.Params = map[string]string{}
		for k, v := range r.Form {
			if key, ok := strings.CutPrefix(k, "param_"); ok && len(v) > 0 {
				in.Params[key] = v[0]
			}
		}
	}

	var org *domain.Org
	if kind == domain.NotifySMS || kind == domain.NotifyVoice {
		org, _ = h.meta.GetOrg(r.Context(), orgID)
	}

	cfg, status, err := buildChannelConfig(r.Context(), kind, in, org)
	if err != nil {
		if errors.Is(err, errPlanRequired) {
			plan.WriteUpgradeRequired(w, r, "managed "+string(kind))
			return
		}
		http.Error(w, err.Error(), status)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		http.Error(w, "missing name", http.StatusBadRequest)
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
	if err := h.meta.CreateNotificationChannel(r.Context(), ch); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/channels?created="+string(ch.ID), http.StatusSeeOther)
}

// channelInput is the kind-specific raw fields a channel create request
// supplies, ready for buildChannelConfig to validate. The HTML form handler
// (Create, above) and the JSON API (ChannelsAPI.Create in channels_api.go)
// each map their own request shape into this before calling it.
type channelInput struct {
	ToAddress    string
	PresetID     string
	URLTemplate  string
	Method       string
	Headers      []notifiers.HeaderKV
	BodyTemplate string
	Phone        string
	Params       map[string]string
}

// errPlanRequired signals that kind is sms/voice and org isn't entitled to
// KissOPS-managed telco. buildChannelConfig has neither the request nor the
// response writer, so it can't call plan.WriteUpgradeRequired itself (that
// needs r, for the HX-Request check, and w, to write its own HTML/JSON body)
// — it hands back this sentinel instead, and each caller does that call.
var errPlanRequired = errors.New("plan required")

// buildChannelConfig validates a channel's kind-specific fields and returns
// the Config map to persist, applying one rule shared by both callers
// (Create above, and the JSON API's ChannelsAPI.Create in channels_api.go):
// for a webhook, the caller's own method/headers/body_template win wherever
// it supplies a non-blank value; the preset fills in only what the caller
// left blank (true for "custom", or when no preset is given). Headers are
// merged as a whole list, not field-by-field: any header list the caller
// sends at all — even one edited down to a single entry — replaces the
// preset's, not just tops it up.
//
// Presets are a starting point, not a lock: the webhook form's Advanced
// disclosure (channels_form_webhook_fields in channels_list.html) prefills
// method/headers/body_template from the preset, but every one of those
// fields stays a plain editable input the user submits back — an unedited
// submit stores the preset's values (the request "supplies" exactly what it
// was prefilled with), an edited one stores the edit. Getting this backwards
// once shipped a bug where any Advanced-disclosure edit to a preset-defined
// field was silently discarded on save.
//
// This lives here, not in either caller, precisely so neither can drift
// from the other. On error, status is the HTTP status the caller should
// use, unless err is errPlanRequired, which every caller special-cases.
func buildChannelConfig(ctx context.Context, kind domain.NotificationKind, in channelInput, org *domain.Org) (map[string]string, int, error) {
	cfg := map[string]string{}
	switch kind {
	case domain.NotifyEmail:
		addr := strings.TrimSpace(in.ToAddress)
		if addr == "" || !strings.Contains(addr, "@") {
			return nil, http.StatusBadRequest, errors.New("invalid to_address")
		}
		cfg["to_address"] = addr
	case domain.NotifyWebhook:
		presetID := strings.TrimSpace(in.PresetID)
		preset := notifiers.PresetByID(presetID)

		urlTmpl := strings.TrimSpace(in.URLTemplate)
		if preset.URLFixed {
			// The preset renders its own URL from params at send time
			// (e.g. the bot token in a Telegram URL) — the user never
			// supplies one.
			urlTmpl = preset.URLTemplate
		} else if urlTmpl == "" {
			return nil, http.StatusBadRequest, errors.New("missing url_template")
		}

		// The caller's own value wins wherever it supplies one; the preset
		// fills in only what the caller left blank. See the doc comment
		// above — this is the one merge both Create handlers must share.
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		if method == "" {
			method = strings.ToUpper(strings.TrimSpace(preset.Method))
		}
		if method == "" {
			method = http.MethodPost
		}
		if method != http.MethodGet && method != http.MethodPost && method != http.MethodPut {
			return nil, http.StatusBadRequest, errors.New("method must be GET, POST, or PUT")
		}
		headers := in.Headers
		if len(headers) == 0 {
			headers = preset.Headers
		}
		bodyTemplate := in.BodyTemplate
		if bodyTemplate == "" {
			bodyTemplate = preset.BodyTemplate
		}

		cfg["preset_id"] = presetID
		cfg["method"] = method
		cfg["url_template"] = urlTmpl
		cfg["body_template"] = bodyTemplate
		cfg["headers_json"] = notifiers.EncodeHeaders(headers)
		for _, prm := range preset.Params {
			v := strings.TrimSpace(in.Params[prm.Key])
			if v == "" {
				v = prm.Default
			}
			if prm.Required && v == "" {
				return nil, http.StatusBadRequest, fmt.Errorf("%s is required", prm.Label)
			}
			cfg["param_"+prm.Key] = v
		}
	case domain.NotifySMS, domain.NotifyVoice:
		if !plan.CanManagedTelco(org) {
			return nil, http.StatusForbidden, errPlanRequired
		}
		phone := strings.TrimSpace(in.Phone)
		if !phoneE164Re.MatchString(phone) {
			return nil, http.StatusBadRequest, errors.New("phone must be E.164 (e.g. +33612345678)")
		}
		cfg["phone"] = phone
	default:
		return nil, http.StatusBadRequest, errors.New("unknown kind")
	}
	return cfg, http.StatusOK, nil
}

func (h *ChannelsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := r.PathValue("id")
	_ = h.meta.DeleteNotificationChannel(r.Context(), orgID, domain.NotificationChannelID(id))
	// Dangling channel IDs in policy stages are intentional: the escalator
	// handles missing channels gracefully. Explicit cleanup is deferred to Phase C.
	http.Redirect(w, r, "/channels", http.StatusSeeOther)
}

// Test delivers a synthetic notification through the configured notifier for
// the channel. No DB row is created — the alert payload is in-memory only.
func (h *ChannelsHandler) Test(w http.ResponseWriter, r *http.Request) {
	if h.notifier == nil {
		http.Error(w, "test sending not configured", http.StatusServiceUnavailable)
		return
	}
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	id := domain.NotificationChannelID(r.PathValue("id"))
	ch, err := h.meta.GetNotificationChannel(r.Context(), orgID, id)
	if err != nil || ch == nil {
		http.Error(w, "channel not found", http.StatusNotFound)
		return
	}

	notif := alerting.Notification{
		AlertID:  "test",
		Severity: domain.SeverityWarning,
		Title:    "KissOPS test alert",
		Summary:  "This is a test from the channel settings page. No incident has occurred.",
		Link:     strings.TrimRight(h.baseURL, "/") + "/channels",
		FiredAt:  time.Now().UTC(),
	}

	if err := h.notifier.Send(r.Context(), *ch, notif); err != nil {
		writeTestToast(w, false, fmt.Sprintf("Test failed: %s", err.Error()))
		return
	}
	writeTestToast(w, true, "Test sent.")
}

// renderPartial executes a named {{define}} block from the channels_list
// template tree (no base layout) — used for HTMX swap targets.
func (h *ChannelsHandler) renderPartial(w http.ResponseWriter, name string, data any) {
	tmpl, ok := h.tmpl["channels_list"]
	if !ok {
		http.Error(w, "template not found: channels_list", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// channelDestination returns the per-kind one-liner shown in the list table.
// A webhook's config is masked through its preset first: a url_fixed preset
// (its URL embeds a secret param, e.g. Telegram's bot token) shows "••••"
// instead of the raw URL.
func channelDestination(ch domain.NotificationChannel) string {
	switch ch.Kind {
	case domain.NotifyEmail:
		return ch.Config["to_address"]
	case domain.NotifyWebhook:
		preset := notifiers.PresetByID(ch.Config["preset_id"])
		masked := notifiers.MaskConfig(preset, ch.Config)
		// Show url_template; fall back to legacy "url" for unmigrated rows.
		if u := masked["url_template"]; u != "" {
			return u
		}
		return masked["url"]
	case domain.NotifySMS, domain.NotifyVoice:
		return ch.Config["phone"]
	}
	return ""
}

func writeTestToast(w http.ResponseWriter, ok bool, msg string) {
	tone := "rose"
	if ok {
		tone = "emerald"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w,
		`<div id="channel-test-toast" class="text-xs text-%s-300">%s</div>`,
		tone, htmlAttrEscape(msg))
}

func htmlAttrEscape(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `<`, "&lt;", `>`, "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func defaultStr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// phoneE164Re enforces strict E.164 at the handler boundary (the notifier
// double-checks at send time). +, country code 1-9, 6-14 more digits.
var phoneE164Re = regexp.MustCompile(`^\+[1-9]\d{6,14}$`)
