// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestPresets_LoadedFromFiles verifies the preset list is built from the
// embedded presets/*.json files: every file becomes a loaded preset, "custom"
// is appended last, every param has a sample, and the list is sorted by
// Order.
func TestPresets_LoadedFromFiles(t *testing.T) {
	ps := Presets()
	if len(ps) < 5 || ps[len(ps)-1].ID != "custom" {
		t.Fatalf("custom must be last, got %d presets ending in %q", len(ps), ps[len(ps)-1].ID)
	}
	entries, err := presetFiles.ReadDir("presets")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, p := range ps {
		ids[p.ID] = true
	}
	for _, e := range entries {
		id := strings.TrimSuffix(e.Name(), ".json")
		if !ids[id] {
			t.Errorf("file %s has no loaded preset", e.Name())
		}
	}
	for _, p := range ps {
		if p.ID == "custom" {
			continue
		}
		for _, prm := range p.Params {
			if _, ok := p.Sample[prm.Key]; !ok {
				t.Errorf("%s: param %s has no sample", p.ID, prm.Key)
			}
		}
	}
	for i := 1; i < len(ps)-1; i++ {
		if ps[i-1].Order > ps[i].Order {
			t.Errorf("presets not sorted by order at %s", ps[i].ID)
		}
	}
}

// TestPresets_Golden renders every preset against the fixture notification
// with its sample params; the golden is the request the service would
// receive.
func TestPresets_Golden(t *testing.T) {
	n := fixtureNotification()
	for _, p := range Presets() {
		if p.ID == "custom" {
			continue
		}
		t.Run(p.ID, func(t *testing.T) {
			cfg := map[string]string{"preset_id": p.ID, "url_template": p.URLTemplate, "body_template": p.BodyTemplate,
				"method": p.Method, "headers_json": EncodeHeaders(p.Headers)}
			if !p.URLFixed {
				cfg["url_template"] = "https://hooks.example.test/incoming/XYZ"
			}
			for k, v := range p.Sample {
				cfg["param_"+k] = v
			}
			ch := domain.NotificationChannel{ID: "ch_golden", Name: "golden", Kind: domain.NotifyWebhook, Config: cfg}
			got := renderRequest(t, ch, n) // method, url, headers, body as a JSON document
			compareGolden(t, filepath.Join("testdata", "presets", p.ID+".golden.json"), got)
		})
	}
}

// TestMaskConfig_URLFixedSecretParam covers a url_fixed preset with a secret
// param (Telegram): the secret param and the rendered URL are masked, other
// keys pass through untouched, and the input map is never mutated.
func TestMaskConfig_URLFixedSecretParam(t *testing.T) {
	p := PresetByID("telegram")
	if !p.URLFixed {
		t.Fatal("expected telegram preset to be url_fixed")
	}
	cfg := map[string]string{
		"preset_id":     "telegram",
		"url_template":  p.URLTemplate,
		"param_token":   "123:sample",
		"param_chat_id": "-100123",
	}
	orig := make(map[string]string, len(cfg))
	for k, v := range cfg {
		orig[k] = v
	}

	got := MaskConfig(p, cfg)

	if got["param_token"] != "••••" {
		t.Errorf("param_token: want masked, got %q", got["param_token"])
	}
	if got["url_template"] != "••••" {
		t.Errorf("url_template: want masked, got %q", got["url_template"])
	}
	if got["param_chat_id"] != "-100123" {
		t.Errorf("param_chat_id: want unchanged, got %q", got["param_chat_id"])
	}
	if got["preset_id"] != "telegram" {
		t.Errorf("preset_id: want unchanged, got %q", got["preset_id"])
	}
	if !reflect.DeepEqual(cfg, orig) {
		t.Errorf("MaskConfig mutated its input: got %+v, want %+v", cfg, orig)
	}
}

// TestMaskConfig_NonURLFixedLeavesURL covers a preset that isn't url_fixed
// (Slack): url_template holds the user-pasted webhook URL, not a preset
// secret, so MaskConfig must leave it untouched.
func TestMaskConfig_NonURLFixedLeavesURL(t *testing.T) {
	p := PresetByID("slack")
	if p.URLFixed {
		t.Fatal("expected slack preset to not be url_fixed")
	}
	cfg := map[string]string{
		"preset_id":    "slack",
		"url_template": "https://hooks.slack.com/services/T000/B000/SECRET",
	}
	got := MaskConfig(p, cfg)
	if got["url_template"] != cfg["url_template"] {
		t.Errorf("url_template: want unchanged, got %q", got["url_template"])
	}
	if got["preset_id"] != "slack" {
		t.Errorf("preset_id: want unchanged, got %q", got["preset_id"])
	}
}

// TestPresetByID_UnknownReturnsCustom ensures the UI fallback works — an
// unknown preset_id (from an older row) renders as "custom" rather than
// blowing up.
func TestPresetByID_UnknownReturnsCustom(t *testing.T) {
	got := PresetByID("does-not-exist")
	if got.ID != "custom" {
		t.Errorf("expected custom fallback, got %q", got.ID)
	}
	got = PresetByID("")
	if got.ID != "custom" {
		t.Errorf("expected custom for empty, got %q", got.ID)
	}
}

func TestHeadersRoundTrip(t *testing.T) {
	in := []HeaderKV{
		{Key: "Content-Type", Value: "application/json"},
		{Key: "Authorization", Value: "Bearer x"},
	}
	enc := EncodeHeaders(in)
	out := DecodeHeaders(enc)
	if len(out) != 2 || out[0].Key != "Content-Type" || out[1].Value != "Bearer x" {
		t.Errorf("round-trip mismatch: %+v", out)
	}
	if DecodeHeaders("") != nil {
		t.Errorf("empty string should decode to nil")
	}
	if DecodeHeaders("not-json") != nil {
		t.Errorf("invalid JSON should decode to nil, not crash")
	}
}

// TestDecodeHeaders_LegacyCasing covers rows persisted before the JSON tags
// on HeaderKV were lowercased: DecodeHeaders must still read them.
func TestDecodeHeaders_LegacyCasing(t *testing.T) {
	out := DecodeHeaders(`[{"Key":"Content-Type","Value":"application/json"}]`)
	if len(out) != 1 || out[0].Key != "Content-Type" || out[0].Value != "application/json" {
		t.Errorf("legacy casing not decoded: %+v", out)
	}
}
