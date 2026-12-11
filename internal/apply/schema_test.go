// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/probes"
)

// durationPattern is the pattern schema.json gives every duration field.
const durationPattern = `^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$`

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	var schema map[string]any
	if err := json.Unmarshal(SchemaJSON, &schema); err != nil {
		t.Fatalf("schema.json is not valid JSON: %v", err)
	}
	return schema
}

func TestSchema_IsValidJSON(t *testing.T) {
	schema := loadSchema(t)
	if got := schema["$schema"]; got != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %v, want draft 2020-12", got)
	}
	if got := schema["required"]; !reflect.DeepEqual(got, []any{"project"}) {
		t.Errorf("required = %v, want [project]", got)
	}
}

func TestSchema_CoversEveryYAMLField(t *testing.T) {
	checkSchemaStruct(t, "kissops.yaml", reflect.TypeOf(Config{}), loadSchema(t))
}

// checkSchemaStruct asserts that node describes the struct typ exactly: a
// closed object with one described property per yaml tag, and no other.
func checkSchemaStruct(t *testing.T, path string, typ reflect.Type, node map[string]any) {
	t.Helper()
	if node["type"] != "object" {
		t.Errorf("%s: type = %v, want object", path, node["type"])
	}
	if node["additionalProperties"] != false {
		t.Errorf("%s: additionalProperties must be false, so editors flag unknown fields as Load does", path)
	}
	props, _ := node["properties"].(map[string]any)
	tags := map[string]bool{}
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		if f.Tag.Get("yaml") == ",inline" {
			// Monitors.Kinds: not one named property but one per
			// probes.Kinds() name but uptime, checked below.
			checkGenericMonitorKindsSchema(t, path, props)
			for _, kind := range genericMonitorKinds() {
				tags[kind] = true
			}
			continue
		}
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if tag == "" {
			t.Errorf("%s: exported field %s has no yaml tag", path, f.Name)
			continue
		}
		tags[tag] = true
		prop, ok := props[tag].(map[string]any)
		if !ok {
			t.Errorf("%s.%s: missing from schema.json", path, tag)
			continue
		}
		if d, _ := prop["description"].(string); d == "" {
			t.Errorf("%s.%s: no description (editors show it as the tooltip)", path, tag)
		}
		checkSchemaType(t, path+"."+tag, f.Type, prop)
	}
	for name := range props {
		if !tags[name] {
			t.Errorf("%s.%s: in schema.json but not in the Go types", path, name)
		}
	}
}

func checkSchemaType(t *testing.T, path string, typ reflect.Type, node map[string]any) {
	t.Helper()
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch {
	case typ == reflect.TypeOf(Duration{}):
		if node["type"] != "string" || node["pattern"] != durationPattern {
			t.Errorf("%s: want a string with the duration pattern, got type %v, pattern %v", path, node["type"], node["pattern"])
		}
	case typ == reflect.TypeOf(NotifyTarget{}):
		checkNotifySchema(t, path, node)
	case typ.Kind() == reflect.Struct:
		checkSchemaStruct(t, path, typ, node)
	case typ.Kind() == reflect.Slice:
		items, ok := node["items"].(map[string]any)
		if node["type"] != "array" || !ok {
			t.Errorf("%s: want an array with items, got type %v", path, node["type"])
			return
		}
		checkSchemaType(t, path+"[]", typ.Elem(), items)
	case typ.Kind() == reflect.String:
		if node["type"] != "string" {
			t.Errorf("%s: type = %v, want string", path, node["type"])
		}
	case typ.Kind() == reflect.Int:
		if node["type"] != "integer" {
			t.Errorf("%s: type = %v, want integer", path, node["type"])
		}
	default:
		t.Errorf("%s: no schema check for Go kind %s; extend checkSchemaType", path, typ.Kind())
	}
}

// checkNotifySchema asserts that node describes an alerts.notify item the way
// NotifyTarget.UnmarshalYAML reads one: a closed object with exactly one of
// notifyKinds. A scalar kind is a described string, the webhook URLs exactly
// one ${NAME} reference as Validate requires; a preset with params is a
// described object, its secret params exactly one ${NAME} reference, its
// required params listed.
func checkNotifySchema(t *testing.T, path string, node map[string]any) {
	t.Helper()
	if node["type"] != "object" || node["additionalProperties"] != false || node["minProperties"] != 1.0 || node["maxProperties"] != 1.0 {
		t.Errorf("%s: want a closed object with exactly one property, got type %v, additionalProperties %v, minProperties %v, maxProperties %v",
			path, node["type"], node["additionalProperties"], node["minProperties"], node["maxProperties"])
	}
	props, _ := node["properties"].(map[string]any)
	kinds := notifyKinds()
	if got, want := slices.Sorted(maps.Keys(props)), slices.Sorted(slices.Values(kinds)); !slices.Equal(got, want) {
		t.Errorf("%s: properties = %v, want %v", path, got, want)
	}
	for _, kind := range kinds {
		prop, _ := props[kind].(map[string]any)
		if d, _ := prop["description"].(string); d == "" {
			t.Errorf("%s.%s: no description (editors show it as the tooltip)", path, kind)
		}
		preset := notifiers.PresetByID(kind)
		if len(preset.Params) == 0 {
			if prop["type"] != "string" {
				t.Errorf("%s.%s: type = %v, want string", path, kind, prop["type"])
			}
			if isWebhookKind(kind) && prop["pattern"] != exactVarRe.String() {
				t.Errorf("%s.%s: pattern = %v, want %s: a webhook URL must be a variable", path, kind, prop["pattern"], exactVarRe)
			}
			continue
		}
		if prop["type"] != "object" || prop["additionalProperties"] != false {
			t.Errorf("%s.%s: want a closed object of params, got type %v, additionalProperties %v", path, kind, prop["type"], prop["additionalProperties"])
		}
		pprops, _ := prop["properties"].(map[string]any)
		if got, want := slices.Sorted(maps.Keys(pprops)), slices.Sorted(slices.Values(paramKeys(preset))); !slices.Equal(got, want) {
			t.Errorf("%s.%s: properties = %v, want %v", path, kind, got, want)
		}
		var wantRequired []string
		for _, prm := range preset.Params {
			pprop, _ := pprops[prm.Key].(map[string]any)
			if pprop["type"] != "string" {
				t.Errorf("%s.%s.%s: type = %v, want string", path, kind, prm.Key, pprop["type"])
			}
			if d, _ := pprop["description"].(string); d == "" {
				t.Errorf("%s.%s.%s: no description", path, kind, prm.Key)
			}
			if prm.Secret && pprop["pattern"] != exactVarRe.String() {
				t.Errorf("%s.%s.%s: pattern = %v, want %s: a secret param must be a variable", path, kind, prm.Key, pprop["pattern"], exactVarRe)
			}
			if prm.Required {
				wantRequired = append(wantRequired, prm.Key)
			}
		}
		gotRequired, _ := prop["required"].([]any)
		var gotRequiredStrings []string
		for _, r := range gotRequired {
			gotRequiredStrings = append(gotRequiredStrings, r.(string))
		}
		slices.Sort(gotRequiredStrings)
		slices.Sort(wantRequired)
		if !slices.Equal(gotRequiredStrings, wantRequired) {
			t.Errorf("%s.%s: required = %v, want %v", path, kind, gotRequiredStrings, wantRequired)
		}
	}
}

// checkGenericMonitorKindsSchema asserts that props (monitors.properties)
// describes one array property per probes.Kinds() name but uptime, the way
// GenericMonitor's UnmarshalYAML reads one: a closed object of name (always
// required), every, grace, and the kind's own fields, required exactly where
// probes.Field.Required says so, an enum where the field is a select.
func checkGenericMonitorKindsSchema(t *testing.T, path string, props map[string]any) {
	t.Helper()
	for _, kind := range genericMonitorKinds() {
		k, ok := probes.Lookup(kind)
		if !ok {
			t.Fatalf("genericMonitorKinds returned unregistered kind %q", kind)
		}
		prop, ok := props[kind].(map[string]any)
		if !ok {
			t.Errorf("%s.%s: missing from schema.json", path, kind)
			continue
		}
		if d, _ := prop["description"].(string); d == "" {
			t.Errorf("%s.%s: no description (editors show it as the tooltip)", path, kind)
		}
		items, ok := prop["items"].(map[string]any)
		if prop["type"] != "array" || !ok {
			t.Errorf("%s.%s: want an array with items, got type %v", path, kind, prop["type"])
			continue
		}
		if items["type"] != "object" || items["additionalProperties"] != false {
			t.Errorf("%s.%s.items: want a closed object, got type %v, additionalProperties %v",
				path, kind, items["type"], items["additionalProperties"])
		}
		iprops, _ := items["properties"].(map[string]any)
		wantKeys := []string{"name", "every", "grace"}
		wantRequired := []string{"name"}
		for _, f := range k.Fields() {
			wantKeys = append(wantKeys, f.Key)
			if f.Required {
				wantRequired = append(wantRequired, f.Key)
			}
		}
		if got, want := slices.Sorted(maps.Keys(iprops)), slices.Sorted(slices.Values(wantKeys)); !slices.Equal(got, want) {
			t.Errorf("%s.%s.items.properties = %v, want %v", path, kind, got, want)
		}
		gotRequired, _ := items["required"].([]any)
		var gotRequiredStrings []string
		for _, r := range gotRequired {
			gotRequiredStrings = append(gotRequiredStrings, r.(string))
		}
		slices.Sort(gotRequiredStrings)
		slices.Sort(wantRequired)
		if !slices.Equal(gotRequiredStrings, wantRequired) {
			t.Errorf("%s.%s.items.required = %v, want %v", path, kind, gotRequiredStrings, wantRequired)
		}
		for _, f := range k.Fields() {
			fp, _ := iprops[f.Key].(map[string]any)
			if d, _ := fp["description"].(string); d == "" {
				t.Errorf("%s.%s.items.%s: no description", path, kind, f.Key)
			}
			if f.Type != "select" {
				continue
			}
			// A select field is anyOf: its own enum, or a ${VAR} reference —
			// kissops-cli apply resolves the variable before a live server ever
			// checks the field for real, the same accommodation
			// probes.ValidateFields makes (kind.go's unresolvedVarPattern).
			anyOf, _ := fp["anyOf"].([]any)
			if len(anyOf) != 2 {
				t.Errorf("%s.%s.items.%s: anyOf = %v, want [enum, ${VAR} pattern]", path, kind, f.Key, fp["anyOf"])
				continue
			}
			enumBranch, _ := anyOf[0].(map[string]any)
			gotEnum, _ := enumBranch["enum"].([]any)
			gotEnumStrings := make([]string, len(gotEnum))
			for i, e := range gotEnum {
				gotEnumStrings[i] = e.(string)
			}
			if !slices.Equal(gotEnumStrings, f.Options) {
				t.Errorf("%s.%s.items.%s: anyOf[0].enum = %v, want %v", path, kind, f.Key, gotEnumStrings, f.Options)
			}
			varBranch, _ := anyOf[1].(map[string]any)
			pat, _ := varBranch["pattern"].(string)
			re, err := regexp.Compile(pat)
			if err != nil || !re.MatchString("${SOME_VAR}") {
				t.Errorf("%s.%s.items.%s: anyOf[1].pattern = %q, want it to accept a ${VAR} reference", path, kind, f.Key, pat)
			}
		}
	}
}

func TestSchema_DurationPatternMatchesLoad(t *testing.T) {
	re := regexp.MustCompile(durationPattern)
	for _, s := range []string{"30s", "5m", "4h", "1h30m", "1.5h", "250ms", "10us", "10µs", "5ns", "${EVERY}"} {
		if !re.MatchString(s) {
			t.Errorf("pattern rejects %q, which Load accepts", s)
		}
		if _, err := time.ParseDuration(s); err != nil && !hasVar(s) {
			t.Errorf("pattern accepts %q, which time.ParseDuration rejects: %v", s, err)
		}
	}
	for _, s := range []string{"", "5 min", "60", "1d", "-5m", "${ EVERY }"} {
		if re.MatchString(s) {
			t.Errorf("pattern accepts %q, which Load rejects or Validate refuses", s)
		}
	}
}

func TestServeSchema_ContentType(t *testing.T) {
	rec := httptest.NewRecorder()
	ServeSchema(rec, httptest.NewRequest(http.MethodGet, "/schema/kissops.json", nil))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/schema+json" {
		t.Errorf("Content-Type = %q, want application/schema+json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control = %q, want public, max-age=300", got)
	}
	if !bytes.Equal(rec.Body.Bytes(), SchemaJSON) {
		t.Error("body is not SchemaJSON")
	}
}

func TestRenderInit_LoadsAndValidates(t *testing.T) {
	const schemaURL = "https://kissops.example.com/schema/kissops.json"
	out, err := RenderInit("shop", schemaURL)
	if err != nil {
		t.Fatalf("RenderInit: %v", err)
	}
	if first, _, _ := strings.Cut(string(out), "\n"); first != "# yaml-language-server: $schema="+schemaURL {
		t.Errorf("first line = %q, want the yaml-language-server schema header", first)
	}

	cfg, missing, err := Load(out, mapLookup(nil), false)
	if err != nil || len(missing) != 0 {
		t.Fatalf("rendered file: Load = %v, missing %v; want it valid as-is, with no variable to set", err, missing)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("rendered file: Validate: %v", err)
	}
	if cfg.Project != "shop" || cfg.Monitors != nil || cfg.Backups != nil || cfg.Alerts != nil {
		t.Errorf("rendered file = %+v, want only project: shop active", cfg)
	}

	t.Run("every commented example is valid once uncommented", func(t *testing.T) {
		src := uncommentAfterProject(string(out))
		cfg, missing, err := Load([]byte(src), mapLookup(map[string]string{"APP_URL": "https://shop.example.com"}), false)
		if err != nil || len(missing) != 0 {
			t.Fatalf("Load = %v, missing %v\n%s", err, missing, src)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v\n%s", err, src)
		}
		if cfg.Monitors == nil || cfg.Monitors.Uptime == nil || len(*cfg.Monitors.Uptime) == 0 ||
			cfg.Monitors.Cron == nil || len(*cfg.Monitors.Cron) == 0 ||
			cfg.Backups == nil || len(*cfg.Backups) == 0 ||
			cfg.Alerts == nil || cfg.Alerts.RoutingKeys == nil || len(*cfg.Alerts.RoutingKeys) == 0 {
			t.Fatalf("uncommented template = %+v, want an example of uptime, cron, backups and routing_keys", cfg)
		}
		if got := (*cfg.Monitors.Uptime)[0].URL; got != "https://shop.example.com" {
			t.Errorf("uptime url = %q, want the ${APP_URL} example expanded", got)
		}
		// Uncommenting alerts: must not send the project's alerts to the
		// example address: notify is commented twice, like policy.
		if cfg.Alerts.Notify != nil {
			t.Errorf("uncommenting alerts: enables notify %+v: alerts would go to the example address", *cfg.Alerts.Notify)
		}

		src = uncommentBlock(src, "# notify:")
		cfg, missing, err = Load([]byte(src), mapLookup(map[string]string{"APP_URL": "https://shop.example.com"}), false)
		if err != nil || len(missing) != 0 {
			t.Fatalf("notify uncommented: Load = %v, missing %v\n%s", err, missing, src)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("notify uncommented: Validate: %v\n%s", err, src)
		}
		if cfg.Alerts == nil || cfg.Alerts.Notify == nil || len(*cfg.Alerts.Notify) == 0 {
			t.Fatalf("notify uncommented: template = %+v, want an example of notify", cfg)
		}
	})

	if _, err := RenderInit("My Shop", schemaURL); err == nil {
		t.Error("RenderInit accepted an invalid slug")
	}
}

// uncommentAfterProject removes one "# " from every line after `project:`,
// the way a user enables the template's examples.
func uncommentAfterProject(s string) string {
	lines := strings.Split(s, "\n")
	after := false
	for i, line := range lines {
		if after {
			lines[i] = strings.TrimPrefix(strings.TrimPrefix(line, "#"), " ")
		}
		if strings.HasPrefix(line, "project:") {
			after = true
		}
	}
	return strings.Join(lines, "\n")
}

// uncommentBlock removes one "# " from the first line that is head after its
// indentation, and from the lines below it that continue the commented block
// ("#" and at least three spaces at the same indentation), the way a user
// enables a nested example such as notify.
func uncommentBlock(s, head string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		if !strings.HasPrefix(line, indent+head) {
			continue
		}
		for j := i; j < len(lines) && (j == i || strings.HasPrefix(lines[j], indent+"#   ")); j++ {
			lines[j] = indent + strings.TrimPrefix(lines[j], indent+"# ")
		}
		break
	}
	return strings.Join(lines, "\n")
}
