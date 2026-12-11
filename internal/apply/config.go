// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package apply is the engine behind `kissops-cli apply`: it loads and validates
// kissops.yaml, plans the changes against a KissOPS server and applies them.
package apply

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/probes"
)

// Config is a kissops.yaml file.
//
// A nil section is absent from the file and leaves that kind of object
// untouched on the server. A non-nil one — even an empty list — is managed:
// objects of that kind it does not declare are reported, and deleted with
// --prune. A key written without a value (`cron:`) decodes as absent.
type Config struct {
	Project  string    `yaml:"project"`
	Name     string    `yaml:"name,omitempty"`
	Monitors *Monitors `yaml:"monitors,omitempty"`
	Backups  *[]Backup `yaml:"backups,omitempty"`
	Alerts   *Alerts   `yaml:"alerts,omitempty"`
	Browser  *Browser  `yaml:"browser,omitempty"`
}

// Browser declares the project's public DSN for browser SDKs. Present, even
// empty, means kissops-cli apply keeps one active public key named
// kissops:browser with these origins and exports it as KISSOPS_PUBLIC_DSN.
// Absent means public keys are not managed.
type Browser struct {
	// Origins the key accepts events from: exact origins
	// (https://app.example.com) or host wildcards (*.example.com). Empty
	// means any origin.
	Origins []string `yaml:"origins,omitempty"`
}

// Monitors holds the two monitor kinds Config itself models (Uptime, Cron)
// and every other kind probes.Kinds() registers (tcp, dns, …); each list is
// managed on its own.
type Monitors struct {
	Uptime *[]Uptime `yaml:"uptime,omitempty"`
	Cron   *[]Cron   `yaml:"cron,omitempty"`
	// Kinds holds every monitors.<kind> list but uptime and cron, keyed by
	// the kind's registered name. yaml.v3's inline map decodes every mapping
	// key Uptime and Cron do not already claim, so a kind the probes
	// registry adds needs no change here — only Validate checks the key
	// against the registry, and only there does an unknown key become an
	// error rather than silently landing in this map.
	//
	// Unlike Uptime and Cron, a key is "managed" the moment it is written at
	// all, even as `tcp:` with no value: a plain Go map has no way to tell
	// that apart from `tcp: []`, so both mean "declared, currently empty" —
	// there is no way to write "leave tcp monitors untouched" other than
	// omitting the key.
	Kinds map[string][]GenericMonitor `yaml:",inline"`
}

// genericMonitorKinds lists every probes.Kinds() name but uptime, in
// registry order: the keys monitors.<kind> accepts besides uptime and cron.
func genericMonitorKinds() []string {
	var out []string
	for _, k := range probes.Kinds() {
		if k.Name() != "uptime" {
			out = append(out, k.Name())
		}
	}
	return out
}

// GenericMonitor is one entry of a monitors.<kind> list, for any kind
// probes.Kinds() registers besides uptime (Uptime above handles that one;
// cron is not in the probes registry, Cron above handles it). Name, Every
// and Grace are the monitor's shared properties, same as Cron's; every other
// key in the mapping is that kind's own field, keyed exactly as its
// probes.Field.Key, and lands in Config as a string — a YAML number or
// boolean keeps its literal text (5 stays "5", true stays "true"), the same
// shape apiclient.MonitorReq.Config and the API expect.
type GenericMonitor struct {
	Name  string
	Every Duration
	Grace Duration
	// Config becomes apiclient.MonitorReq.Config, which is an omitempty JSON
	// field: an update that sends an empty Config is indistinguishable on
	// the wire from one that omits it, and the server keeps the monitor's
	// existing config on an omitted one (internal/web/handlers/monitors_api.go,
	// Update). So a generic-kind monitor's Config must never legitimately be
	// empty once it validates — apply could never clear it to empty through
	// a normal update. probes.Register enforces this by refusing to
	// register a kind with no required field, so this invariant does not
	// need policing here: k.Validate(Config) already fails on an empty
	// Config for every registered kind.
	Config map[string]string
	// Line is the line of the item's mapping in kissops.yaml, for Validate's
	// errors.
	Line int
}

// UnmarshalYAML reads name, every and grace typed, the same way Cron does,
// and every other key of the mapping as a plain string into Config. Its
// errors carry the line and are yaml.TypeErrors, so decoding goes on and
// every bad field of every item is reported at once.
func (g *GenericMonitor) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: monitor item must be a mapping", n.Line)}}
	}
	*g = GenericMonitor{Line: n.Line}
	var errs []string
	fail := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	decodeInto := func(v *yaml.Node, out any) {
		if err := v.Decode(out); err != nil {
			if te, ok := err.(*yaml.TypeError); ok {
				errs = append(errs, te.Errors...)
			} else {
				errs = append(errs, err.Error())
			}
		}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if value.Kind == yaml.AliasNode {
			value = value.Alias
		}
		switch key.Value {
		case "name":
			decodeInto(value, &g.Name)
		case "every":
			decodeInto(value, &g.Every)
		case "grace":
			decodeInto(value, &g.Grace)
		default:
			if value.Kind != yaml.ScalarNode {
				fail("line %d: %s must be a plain value", value.Line, key.Value)
				continue
			}
			v := value.Value
			if value.ShortTag() == "!!null" {
				v = ""
			}
			if g.Config == nil {
				g.Config = map[string]string{}
			}
			g.Config[key.Value] = v
		}
	}
	if len(errs) > 0 {
		return &yaml.TypeError{Errors: errs}
	}
	return nil
}

// MarshalYAML writes the item the way monitors.<kind> reads one: name, then
// every and grace when the exporter set them (a value it left zero takes the
// server's own default and is left out), then its own fields sorted by key —
// the mirror of UnmarshalYAML. A plain Go map would do, but yaml.v3 encodes
// one with every key alphabetised, name included; building the mapping node
// directly keeps name first.
func (g GenericMonitor) MarshalYAML() (any, error) {
	n := &yaml.Node{Kind: yaml.MappingNode}
	str := func(s string) *yaml.Node {
		v := &yaml.Node{}
		v.SetString(s)
		return v
	}
	add := func(k string, v *yaml.Node) { n.Content = append(n.Content, str(k), v) }
	add("name", str(g.Name))
	if g.Every.Duration > 0 {
		add("every", str(formatDuration(g.Every.Duration)))
	}
	if g.Grace.Duration > 0 {
		add("grace", str(formatDuration(g.Grace.Duration)))
	}
	for _, k := range slices.Sorted(maps.Keys(g.Config)) {
		add(k, str(g.Config[k]))
	}
	return n, nil
}

// Uptime is an HTTP check run by the server. Zero values take the server
// defaults: timeout 10s, expected_status 200, method GET.
type Uptime struct {
	Name           string   `yaml:"name"`
	URL            string   `yaml:"url"`
	Timeout        Duration `yaml:"timeout,omitempty"`
	ExpectedStatus int      `yaml:"expected_status,omitempty"`
	Method         string   `yaml:"method,omitempty"`
	BodyContains   string   `yaml:"body_contains,omitempty"`
}

// Cron is a heartbeat: the job pings every Every, and a ping more than Grace
// late opens an alert.
type Cron struct {
	Name  string   `yaml:"name"`
	Every Duration `yaml:"every"`
	Grace Duration `yaml:"grace"`
}

// Backup is a backup report expected from Source every Every.
type Backup struct {
	Source string   `yaml:"source"`
	Every  Duration `yaml:"every"`
	Grace  Duration `yaml:"grace,omitempty"`
}

// Alerts routes the project's alerts — to an existing escalation policy, or
// to the targets of the policy Notify manages, never both — and manages its
// routing keys.
type Alerts struct {
	Policy      string          `yaml:"policy,omitempty"`
	Notify      *[]NotifyTarget `yaml:"notify,omitempty"`
	RoutingKeys *[]string       `yaml:"routing_keys,omitempty"`

	// policySet records that the file has a policy key: a string alone
	// cannot tell `policy: ""` from no policy at all.
	policySet bool
}

// NotifyTarget is one alerts.notify item, who is told when the project opens
// an alert: Kind is its key, one of notifyKinds. A scalar kind (email,
// oncall, webhook, or a pasted-URL preset such as slack) holds Value; a
// url_fixed preset with params (such as ntfy or pushover) holds Params
// instead, one entry per notifiers.Preset.Params key.
type NotifyTarget struct {
	Kind   string
	Value  string
	Params map[string]string
	Line   int // of the item in kissops.yaml; 0 when not loaded from a file

	// literalSecrets records, by param key, that the file writes a secret
	// param as anything but exactly one ${NAME} reference; the empty key
	// stands for Value on a scalar kind (a webhook URL is its one secret).
	// Load sets these from the unexpanded text, and Validate refuses each:
	// kissops.yaml is committed.
	literalSecrets []string
}

// notifyKinds are the keys of an alerts.notify item: email, oncall and
// webhook (the custom webhook preset), then every other preset id the
// registry lists, in registry order.
func notifyKinds() []string {
	out := []string{"email", "oncall", "webhook"}
	for _, p := range notifiers.Presets() {
		if p.ID != "custom" {
			out = append(out, p.ID)
		}
	}
	return out
}

// notifyKindList is notifyKinds as an English list, for error messages.
func notifyKindList() string {
	kinds := notifyKinds()
	if len(kinds) == 1 {
		return kinds[0]
	}
	return strings.Join(kinds[:len(kinds)-1], ", ") + " or " + kinds[len(kinds)-1]
}

// isWebhookKind reports whether a notify kind's scalar Value is a webhook
// URL: a secret, which the file must take from a variable. False for email
// and oncall, and for a url_fixed preset with params, which holds its secrets
// in Params instead.
func isWebhookKind(kind string) bool {
	return kind != "email" && kind != "oncall" && len(notifiers.PresetByID(kind).Params) == 0
}

// paramKeys lists a preset's param keys in the order it defines them, for the
// "takes a mapping of …" error.
func paramKeys(p notifiers.Preset) []string {
	keys := make([]string, len(p.Params))
	for i, prm := range p.Params {
		keys[i] = prm.Key
	}
	return keys
}

var identifierRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// UnmarshalYAML reads a mapping with exactly one key of notifyKinds, whose
// value is a string (Value) for a scalar kind, or for a preset with params, a
// string (leaving Params nil — Validate reports the expected mapping shape)
// or a mapping of param key to string (Params). Its errors carry the line but
// never a value, which may be a secret, and are yaml.TypeErrors, so every bad
// item is reported at once.
func (t *NotifyTarget) UnmarshalYAML(n *yaml.Node) error {
	fail := func(msg string) error {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: alerts.notify item %s", n.Line, msg)}}
	}
	if n.Kind != yaml.MappingNode {
		return fail("must be a mapping with one key, such as `email: oncall@example.com`")
	}
	if len(n.Content) != 2 {
		return fail("must have exactly one key: " + notifyKindList())
	}
	key, value := n.Content[0], n.Content[1]
	if !slices.Contains(notifyKinds(), key.Value) {
		name := "an unknown key" // a key that is no name may be a pasted value
		if identifierRe.MatchString(key.Value) {
			name = fmt.Sprintf("unknown key %q", key.Value)
		}
		return fail("has " + name + ": want " + notifyKindList())
	}
	if value.Kind == yaml.AliasNode {
		value = value.Alias
	}
	preset := notifiers.PresetByID(key.Value)
	*t = NotifyTarget{Kind: key.Value, Line: n.Line}
	if len(preset.Params) == 0 {
		if value.Kind != yaml.ScalarNode {
			return fail(key.Value + " must be a string")
		}
		t.Value = value.Value
		if value.ShortTag() == "!!null" { // `email:` or `email: ~`
			t.Value = ""
		}
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return nil // a scalar (or null) given for a params preset: Validate reports the expected shape
	}
	params := make(map[string]string, len(value.Content)/2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		pk, pv := value.Content[i], value.Content[i+1]
		if pv.Kind == yaml.AliasNode {
			pv = pv.Alias
		}
		if pv.Kind != yaml.ScalarNode {
			return fail(fmt.Sprintf("%s.%s must be a string", key.Value, pk.Value))
		}
		v := pv.Value
		if pv.ShortTag() == "!!null" {
			v = ""
		}
		params[pk.Value] = v
	}
	t.Params = params
	return nil
}

// MarshalYAML writes the target as kissops.yaml does: a mapping of its kind to
// its value, such as `email: oncall@example.com`, or for a params preset, to
// a mapping of its params, such as `ntfy: {server: ..., topic: ...}`.
func (t NotifyTarget) MarshalYAML() (any, error) {
	if len(notifiers.PresetByID(t.Kind).Params) > 0 {
		return map[string]map[string]string{t.Kind: t.Params}, nil
	}
	return map[string]string{t.Kind: t.Value}, nil
}

// Duration is a Go duration string such as "30s", "5m" or "4h".
//
// A value holding a ${NAME} placeholder is not parsed but marked Unresolved,
// and Validate skips it. Load parses durations again after expanding
// variables, so one only stays Unresolved when Load allows missing variables.
type Duration struct {
	time.Duration
	Unresolved bool
}

// UnmarshalYAML parses the value with time.ParseDuration. Its errors carry the
// line and are yaml.TypeErrors, so decoding goes on and every bad field is
// reported at once.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: invalid duration: want a value such as 30s, 5m or 4h", n.Line)}}
	}
	if hasVar(n.Value) {
		*d = Duration{Unresolved: true}
		return nil
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: invalid duration %q (use a value such as 30s, 5m or 4h)", n.Line, n.Value)}}
	}
	*d = Duration{Duration: v}
	return nil
}

// MarshalYAML writes the duration as kissops.yaml does, without zero units:
// 24h, 1h30m, 1m30s. An Unresolved duration is an error: its placeholder is
// not kept, so there is nothing to write.
func (d Duration) MarshalYAML() (any, error) {
	if d.Unresolved {
		return nil, errors.New("cannot write an unresolved duration: its ${NAME} placeholder is not kept")
	}
	return formatDuration(d.Duration), nil
}

// varRe matches a ${NAME} placeholder. Nothing else is special: $NAME, $5 and
// a lone $ are literal text.
var varRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func hasVar(s string) bool { return varRe.MatchString(s) }

// exactVarRe matches a value that is exactly one ${NAME} placeholder.
var exactVarRe = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

// Load decodes kissops.yaml and expands ${NAME} placeholders in its values
// with lookup. It also returns the sorted names lookup did not resolve: they
// are an error unless allowMissing, in which case their placeholders stay in
// the config (as text in strings, as Unresolved durations). A variable whose
// value itself holds a ${NAME} reference is an error in both modes.
//
// Placeholders are supported in string and duration fields; mapping keys and
// comments are never expanded, and expected_status must be a literal. The
// webhook URLs of alerts.notify must be exactly one placeholder in the file as
// written: Load records which are not, and Validate reports them.
func Load(raw []byte, lookup func(string) (string, bool), allowMissing bool) (*Config, []string, error) {
	// Unknown fields are caught here, on the original text, and only here:
	// (*yaml.Node).Decode below ignores KnownFields. Placeholder durations
	// are Unresolved in this pass, not errors. The notify values it decodes
	// are the text as written.
	var unexpanded Config
	strict := yaml.NewDecoder(bytes.NewReader(raw))
	strict.KnownFields(true)
	if err := strict.Decode(&unexpanded); err != nil {
		if errors.Is(err, io.EOF) { // no document: an empty or comment-only file
			return &Config{}, nil, nil
		}
		return nil, nil, err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	missing, err := expand(&doc, lookup)
	slices.Sort(missing)
	missing = slices.Compact(missing)
	if len(missing) > 0 && !allowMissing {
		err = errors.Join(err, fmt.Errorf("missing variables: %s (set them in your shell or in .env)", strings.Join(missing, ", ")))
	}
	if err != nil {
		return nil, missing, err
	}

	// Decoding the expanded node keeps the original line numbers in errors.
	var cfg Config
	if err := doc.Decode(&cfg); err != nil {
		return nil, missing, err
	}
	if cfg.Alerts != nil {
		cfg.Alerts.policySet = mappingValue(mappingValue(&doc, "alerts"), "policy") != nil
		markLiteralSecrets(cfg.Alerts.Notify, unexpanded.Alerts)
	}
	return &cfg, missing, nil
}

// markLiteralSecrets flags each secret of notify — a scalar kind's webhook
// URL, or a params preset's secret param — that the same item of the
// unexpanded file does not write as exactly one ${NAME} reference. Both
// decodes share one document, so the items line up; were one missing, its
// secret would be flagged. literalSecrets holds "" for a flagged scalar
// Value, or the param key for a flagged Params entry.
func markLiteralSecrets(notify *[]NotifyTarget, unexpanded *Alerts) {
	if notify == nil {
		return
	}
	var written []NotifyTarget
	if unexpanded != nil && unexpanded.Notify != nil {
		written = *unexpanded.Notify
	}
	for i := range *notify {
		t := &(*notify)[i]
		var asWritten NotifyTarget
		if i < len(written) {
			asWritten = written[i]
		}
		t.literalSecrets = nil
		preset := notifiers.PresetByID(t.Kind)
		if len(preset.Params) == 0 {
			if isWebhookKind(t.Kind) && !exactVarRe.MatchString(asWritten.Value) {
				t.literalSecrets = append(t.literalSecrets, "")
			}
			continue
		}
		for _, p := range preset.Params {
			// An absent or empty param is a "required" concern, not a
			// literal-secret one: only a param the file actually writes,
			// other than as exactly one ${NAME}, is flagged.
			if v := asWritten.Params[p.Key]; p.Secret && v != "" && !exactVarRe.MatchString(v) {
				t.literalSecrets = append(t.literalSecrets, p.Key)
			}
		}
	}
}

// expand replaces ${NAME} in every scalar value under n — mapping values and
// sequence items, never mapping keys — and returns the names lookup did not
// resolve, leaving their placeholders in place.
//
// Substituted text is not expanded again, so a value that itself holds a
// ${NAME} reference (common in compose-style .env files) is an error, one per
// variable: passed through, it would reach the server as literal text.
func expand(n *yaml.Node, lookup func(string) (string, bool)) ([]string, error) {
	var missing []string
	nested := map[string]string{} // variable → the reference its value holds
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		switch n.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, c := range n.Content {
				walk(c)
			}
		case yaml.MappingNode:
			for i := 1; i < len(n.Content); i += 2 {
				walk(n.Content[i])
			}
		case yaml.ScalarNode:
			n.Value = varRe.ReplaceAllStringFunc(n.Value, func(ref string) string {
				name := ref[2 : len(ref)-1]
				v, ok := lookup(name)
				if !ok {
					missing = append(missing, name)
					return ref
				}
				if inner := varRe.FindString(v); inner != "" {
					nested[name] = inner
				}
				return v
			})
		}
		// An AliasNode shares its anchor's node, expanded where it is defined.
	}
	walk(n)

	var errs []error
	for _, name := range slices.Sorted(maps.Keys(nested)) {
		errs = append(errs, fmt.Errorf("%s's value contains %s: nested variables are not supported", name, nested[name]))
	}
	return missing, errors.Join(errs...)
}

// mappingValue returns the value of key in the mapping n (or in the mapping a
// document or alias n stands for), or nil.
func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Validate reports every problem in the config, joined with errors.Join.
// Values still holding a ${NAME} placeholder are not checked.
func (c *Config) Validate() error {
	v := &validator{}
	switch {
	case c.Project == "":
		v.add("project is required")
	case !hasVar(c.Project) && !slugRe.MatchString(c.Project):
		v.add("project %q must be a slug: lowercase letters, digits and dashes, not starting with a dash", c.Project)
	}
	if c.Monitors != nil {
		v.monitors(c.Monitors)
	}
	if c.Backups != nil {
		v.backups(*c.Backups)
	}
	if c.Alerts != nil {
		v.alerts(c.Alerts)
	}
	if c.Browser != nil {
		v.browser(c.Browser)
	}
	return errors.Join(v.errs...)
}

type validator struct{ errs []error }

func (v *validator) add(format string, args ...any) {
	v.errs = append(v.errs, fmt.Errorf(format, args...))
}

// label names a list item in errors: `monitors.uptime[0] "web"`.
func label(where, name string) string {
	if name == "" {
		return where
	}
	return fmt.Sprintf("%s %q", where, name)
}

func (v *validator) monitors(m *Monitors) {
	names := newUniqueNames(func(key string) string { return key + " in environment variable names" })
	if m.Uptime != nil {
		for i, u := range *m.Uptime {
			where := fmt.Sprintf("monitors.uptime[%d]", i)
			at := label(where, u.Name)
			v.monitorName(names, where, u.Name)
			switch {
			case u.URL == "":
				v.add("%s: url is required", at)
			case !hasVar(u.URL) && !strings.HasPrefix(u.URL, "http://") && !strings.HasPrefix(u.URL, "https://"):
				v.add("%s: url must start with http:// or https://", at)
			}
			switch t := u.Timeout; {
			case t.Unresolved || t.Duration == 0:
			case t.Duration < time.Second || t.Duration > 30*time.Second:
				v.add("%s: timeout %s must be between 1s and 30s (omit it for the 10s default)", at, t.Duration)
			default:
				v.wholeSeconds(at, "timeout", t.Duration)
			}
			if u.Method != "" && !hasVar(u.Method) && u.Method != "GET" && u.Method != "HEAD" && u.Method != "POST" {
				v.add("%s: method %q must be GET, HEAD or POST", at, u.Method)
			}
			if s := u.ExpectedStatus; s != 0 && (s < 100 || s > 599) {
				v.add("%s: expected_status %d must be between 100 and 599", at, s)
			}
		}
	}
	if m.Cron != nil {
		for i, c := range *m.Cron {
			where := fmt.Sprintf("monitors.cron[%d]", i)
			at := label(where, c.Name)
			v.monitorName(names, where, c.Name)
			v.positive(at, "every", c.Every)
			v.positive(at, "grace", c.Grace)
		}
	}
	v.genericMonitors(names, m.Kinds)
}

// genericMonitors validates every monitors.<kind> list but uptime and cron:
// each key of kinds must name a registered kind other than uptime, and each
// of its entries a unique name, an every/grace that is either omitted (the
// server default applies) or a positive whole number of seconds, and a
// Config that kind's own Validate accepts.
func (v *validator) genericMonitors(names *uniqueNames, kinds map[string][]GenericMonitor) {
	if len(kinds) == 0 {
		return
	}
	known := genericMonitorKinds()
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		entries := kinds[kind]
		k, ok := probes.Lookup(kind)
		if !ok || kind == "uptime" {
			msg := fmt.Sprintf("unknown monitor kind %s; known: %s", kind, strings.Join(known, ", "))
			if len(entries) > 0 && entries[0].Line > 0 {
				msg = fmt.Sprintf("line %d: %s", entries[0].Line, msg)
			}
			v.errs = append(v.errs, errors.New(msg))
			continue
		}
		for i, g := range entries {
			where := fmt.Sprintf("monitors.%s[%d]", kind, i)
			at := label(where, g.Name)
			v.monitorName(names, where, g.Name)
			v.optionalPositive(at, "every", g.Every)
			v.optionalPositive(at, "grace", g.Grace)
			if err := k.Validate(g.Config); err != nil {
				if g.Line > 0 {
					v.add("line %d: %s: %s", g.Line, at, err)
				} else {
					v.add("%s: %s", at, err)
				}
			}
		}
	}
}

func (v *validator) monitorName(names *uniqueNames, where, name string) {
	if name == "" {
		v.add("%s: name is required", where)
		return
	}
	names.check(v, where, name)
}

// positive requires a duration greater than 0, in whole seconds.
func (v *validator) positive(at, field string, d Duration) {
	switch {
	case d.Unresolved:
	case d.Duration <= 0:
		v.add("%s: %s must be set and greater than 0", at, field)
	default:
		v.wholeSeconds(at, field, d.Duration)
	}
}

// optionalPositive is positive, but a duration left at its zero value is not
// an error: the server default applies, the way a generic kind's every and
// grace work (unlike cron's, which are required).
func (v *validator) optionalPositive(at, field string, d Duration) {
	switch {
	case d.Unresolved || d.Duration == 0:
	case d.Duration < 0:
		v.add("%s: %s must not be negative", at, field)
	default:
		v.wholeSeconds(at, field, d.Duration)
	}
}

// wholeSeconds rejects a fraction of a second: the server stores whole
// seconds, so 1500ms would be saved as 1s and differ on every apply.
func (v *validator) wholeSeconds(at, field string, d time.Duration) {
	if d%time.Second != 0 {
		v.add("%s: %s %s must be a whole number of seconds", at, field, d)
	}
}

func (v *validator) backups(backups []Backup) {
	sources := map[string]string{} // source → where it is first declared
	for i, b := range backups {
		where := fmt.Sprintf("backups[%d]", i)
		at := label(where, b.Source)
		switch prev, dup := sources[b.Source]; {
		case b.Source == "":
			v.add("%s: source is required", at)
		case hasVar(b.Source):
		case dup:
			v.add("%s: source is already used by %s", at, prev)
		default:
			sources[b.Source] = where
		}
		v.positive(at, "every", b.Every)
		switch g := b.Grace; {
		case g.Unresolved:
		case g.Duration < 0:
			v.add("%s: grace must not be negative", at)
		default:
			v.wholeSeconds(at, "grace", g.Duration)
		}
	}
}

func (v *validator) alerts(a *Alerts) {
	if a.policySet && a.Policy == "" {
		v.add("alerts.policy must not be empty (remove the key to leave the project's policy unchanged)")
	}
	if a.Notify != nil {
		if len(*a.Notify) == 0 { // a managed policy would page nobody, silently
			v.add("alerts.notify needs at least one target — remove the key to stop managing notifications")
		}
		if a.policySet || a.Policy != "" {
			v.add("alerts.notify and alerts.policy cannot be used together: notify links the project to its own managed policy")
		}
		v.notify(*a.Notify)
	}
	if a.RoutingKeys == nil {
		return
	}
	names := newUniqueNames(func(key string) string { return "KISSOPS_ALERT_ROUTING_KEY_" + key })
	for i, name := range *a.RoutingKeys {
		where := fmt.Sprintf("alerts.routing_keys[%d]", i)
		if name == "" {
			v.add("%s: must not be empty", where)
			continue
		}
		names.check(v, where, name)
	}
}

// notify checks each target's value or params for its kind — a mapping only
// where the preset has params, required params present, no secret written
// literally — and that no target is listed twice. Its errors name the item,
// never the value: a webhook URL, an email address or a param may be a
// secret or personal data.
func (v *validator) notify(targets []NotifyTarget) {
	first := map[string]int{} // a target's channelTag → index of the first such target
	for i, t := range targets {
		at := fmt.Sprintf("alerts.notify[%d].%s", i, t.Kind)
		if !slices.Contains(notifyKinds(), t.Kind) {
			v.add("alerts.notify[%d]: unknown kind %q: want %s", i, t.Kind, notifyKindList())
			continue
		}
		preset := notifiers.PresetByID(t.Kind)
		skip := false
		if len(preset.Params) > 0 {
			if t.Params == nil {
				v.add("%s takes a mapping of %s", at, strings.Join(paramKeys(preset), ", "))
				continue
			}
			for _, key := range t.literalSecrets {
				v.add("%s.%s must reference a variable such as ${%s}: kissops.yaml is meant to be committed",
					at, key, strings.ToUpper(t.Kind)+"_"+strings.ToUpper(key))
				skip = true
			}
			for _, p := range preset.Params {
				if p.Required && p.Default == "" && t.Params[p.Key] == "" {
					v.add("%s.%s is required", at, p.Key)
				}
			}
		} else {
			switch {
			case slices.Contains(t.literalSecrets, ""):
				v.add("%s must reference a variable such as ${%s}: kissops.yaml is meant to be committed", at, webhookVariable(t.Kind))
				skip = true
			case hasVar(t.Value):
				skip = true
			case isWebhookKind(t.Kind) && !strings.HasPrefix(t.Value, "https://") && !strings.HasPrefix(t.Value, "http://"):
				v.add("%s must be an http:// or https:// URL", at)
			case t.Kind == "email" && !strings.Contains(t.Value, "@"):
				v.add("%s must be an email address", at)
			case t.Kind == "oncall" && t.Value == "":
				v.add("%s must not be empty", at)
			}
		}
		if skip {
			continue
		}
		key := channelTag(t.Kind, t.Value, t.Params)
		if j, dup := first[key]; dup {
			v.add("alerts.notify[%d] repeats alerts.notify[%d]", i, j)
			continue
		}
		first[key] = i
	}
}

// reOrigin matches one browser.origins entry: an exact origin with an
// optional port and no path, or a host wildcard. It is stricter than the
// server's own check (internal/web/handlers.validateOrigins, which only asks
// for a "://" or a "*." prefix), so a typo is an error in the file rather
// than an origin that never matches at ingest time.
var reOrigin = regexp.MustCompile(`^(https?://[A-Za-z0-9.-]+(:\d+)?|\*\.[A-Za-z0-9.-]+)$`)

// browser checks the declared origins. They are compared lower-cased, as the
// server stores them, so two entries differing only in case are one origin.
func (v *validator) browser(b *Browser) {
	seen := map[string]int{}
	for i, o := range b.Origins {
		if hasVar(o) {
			continue
		}
		where := fmt.Sprintf("browser.origins[%d]", i)
		if !reOrigin.MatchString(o) {
			v.add("%s: %q is not an origin (https://host[:port]) or a host wildcard (*.example.com)", where, o)
			continue
		}
		key := strings.ToLower(o)
		if j, dup := seen[key]; dup {
			v.add("%s: repeats browser.origins[%d]", where, j)
		}
		seen[key] = i
	}
}

// webhookVariable is the variable name errors suggest for a webhook kind:
// SLACK_WEBHOOK_URL, …, and WEBHOOK_URL for a custom webhook.
func webhookVariable(kind string) string {
	if kind == "webhook" {
		return "WEBHOOK_URL"
	}
	return strings.ToUpper(kind) + "_WEBHOOK_URL"
}

// uniqueNames checks one namespace of names: they must be distinct, and stay
// distinct once EnvKey turns them into environment-variable suffixes.
type uniqueNames struct {
	names map[string]string // name → where it is first declared
	keys  map[string]string // EnvKey(name) → label of that declaration
	env   func(key string) string
}

func newUniqueNames(env func(key string) string) *uniqueNames {
	return &uniqueNames{names: map[string]string{}, keys: map[string]string{}, env: env}
}

func (u *uniqueNames) check(v *validator, where, name string) {
	if hasVar(name) {
		return
	}
	at := label(where, name)
	if prev, dup := u.names[name]; dup {
		v.add("%s: name is already used by %s", at, prev)
		return
	}
	u.names[name] = where
	key := EnvKey(name)
	if prev, dup := u.keys[key]; dup {
		v.add("%s: name collides with %s: both become %s", at, prev, u.env(key))
		return
	}
	u.keys[key] = at
}

// EnvKey turns a name into an environment-variable suffix: upper-cased, with
// every character outside [A-Z0-9] replaced by '_'.
func EnvKey(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}
