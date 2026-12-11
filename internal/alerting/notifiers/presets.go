// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed presets/*.json
var presetFiles embed.FS

// HeaderKV is one HTTP header in a webhook channel's config. Both fields are
// JSON-tagged because Config["headers_json"] persists a []HeaderKV. Rows
// written before this field lowercased its tags stored "Key"/"Value";
// DecodeHeaders below still reads those.
type HeaderKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Param is one input a preset asks the user for. Its value is stored as
// Config["param_<Key>"] and reaches templates as {{.Params.<Key>}}.
type Param struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
	Default     string `json:"default,omitempty"`
	Secret      bool   `json:"secret,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Preset is one entry of the "Add a channel" grid, loaded from
// presets/<id>.json. Selecting it prefills the webhook editor; the user may
// edit the result, so Send reads the channel's config, never the preset.
//
// JSON-body presets pipe user-controlled strings through the `json` func so
// embedded quotes / newlines in alert titles can't break out of the JSON
// string. Format: `… {{printf "fmt" .a .b … | json}} …` — `json` returns the
// value already wrapped in its quotes, so no surrounding `"` in the template.
type Preset struct {
	ID           string            `json:"id"`
	Label        string            `json:"label"`
	Description  string            `json:"description"`
	Order        int               `json:"order"`
	Docs         string            `json:"docs,omitempty"`
	Method       string            `json:"method"`
	URLTemplate  string            `json:"url_template,omitempty"`
	Headers      []HeaderKV        `json:"headers,omitempty"`
	BodyTemplate string            `json:"body_template,omitempty"`
	Hint         string            `json:"hint,omitempty"`
	Params       []Param           `json:"params,omitempty"`
	URLFixed     bool              `json:"url_fixed,omitempty"`
	Sample       map[string]string `json:"sample,omitempty"`
}

var custom = Preset{
	ID: "custom", Label: "Custom webhook", Order: 1 << 30,
	Description: "Any HTTP endpoint. Method, headers and body are templatable.",
	Hint:        "Available vars: {{.Alert.Title}}, {{.Alert.Summary}}, {{.Alert.Severity}}, {{.Alert.Link}}, {{.Alert.Project}}, {{.Alert.Host}}. Pipes: urlquery, json, htmlescape.",
}

var presets = mustLoadPresets()

// Presets is the dropdown and card order: files sorted by order then id,
// then custom, always last.
func Presets() []Preset { return presets }

func mustLoadPresets() []Preset {
	entries, err := presetFiles.ReadDir("presets")
	if err != nil {
		panic("notifiers: presets: " + err.Error())
	}
	var out []Preset
	seen := map[string]bool{}
	for _, e := range entries {
		raw, err := presetFiles.ReadFile("presets/" + e.Name())
		if err != nil {
			panic("notifiers: presets: " + err.Error())
		}
		var p Preset
		if err := json.Unmarshal(raw, &p); err != nil {
			panic(fmt.Sprintf("notifiers: presets/%s: %v", e.Name(), err))
		}
		if p.ID == "" || p.ID+".json" != e.Name() || p.ID == "custom" || seen[p.ID] {
			panic(fmt.Sprintf("notifiers: presets/%s: id must equal the file name and be unique", e.Name()))
		}
		if p.Method == "" {
			p.Method = "POST"
		}
		for _, prm := range p.Params {
			if _, ok := p.Sample[prm.Key]; !ok {
				panic(fmt.Sprintf("notifiers: presets/%s: param %s needs a sample", e.Name(), prm.Key))
			}
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].ID < out[j].ID
	})
	return append(out, custom)
}

// PresetByID returns the preset, or custom when id is empty or unknown, so a
// stored channel whose preset was removed still renders and sends.
func PresetByID(id string) Preset {
	for _, p := range presets {
		if p.ID == id {
			return p
		}
	}
	return custom
}

// ParamsFromConfig lifts Config["param_<key>"] into a map for templates.
func ParamsFromConfig(cfg map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range cfg {
		if strings.HasPrefix(k, "param_") {
			out[strings.TrimPrefix(k, "param_")] = v
		}
	}
	return out
}

// MaskConfig copies cfg with secret params and, for url_fixed presets, the
// rendered URL replaced by "••••". Lists, the API and export show this.
func MaskConfig(p Preset, cfg map[string]string) map[string]string {
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	for _, prm := range p.Params {
		if prm.Secret && out["param_"+prm.Key] != "" {
			out["param_"+prm.Key] = "••••"
		}
	}
	if p.URLFixed && out["url_template"] != "" {
		out["url_template"] = "••••"
	}
	return out
}

// EncodeHeaders serialises a []HeaderKV into the JSON form stored in
// Config["headers_json"]. Returns "[]" for an empty list.
func EncodeHeaders(h []HeaderKV) string {
	if len(h) == 0 {
		return "[]"
	}
	b, err := json.Marshal(h)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// DecodeHeaders parses Config["headers_json"] into a []HeaderKV. An empty or
// malformed value yields nil — callers treat that as "no extra headers".
// Rows are decoded via []map[string]string so both the current lowercase
// "key"/"value" tags and the legacy "Key"/"Value" casing are accepted.
func DecodeHeaders(s string) []HeaderKV {
	if s == "" {
		return nil
	}
	var rows []map[string]string
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return nil
	}
	out := make([]HeaderKV, 0, len(rows))
	for _, r := range rows {
		k, ok := r["key"]
		if !ok {
			k = r["Key"]
		}
		v, ok := r["value"]
		if !ok {
			v = r["Value"]
		}
		out = append(out, HeaderKV{Key: k, Value: v})
	}
	return out
}
