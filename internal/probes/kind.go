// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A Kind is one way to probe a target. Kinds register themselves from
// init() in this package; the runner, the form, the API, the CLI and
// kissops-cli apply all read the registry, so a new kind touches no other file.
type Field struct {
	Key, Label, Placeholder, Help, Default string
	Type                                   string // "text" | "number" | "select" | "host" | "hostport"
	Options                                []string
	Required                               bool
}

// Env is the dial/resolve/HTTP surface a Kind probes through. It is built by
// the runner (WithPolicy in production, TestEnv in kind tests) so a Kind
// never imports netguard directly.
type Env struct {
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	LookupHost func(ctx context.Context, host string) ([]string, error)
	HTTP       *http.Client
	Timeout    time.Duration
	// Proxied reports whether a destination host goes through the outbound
	// proxy (netguard.Policy.Proxied). nil means no proxy is set.
	Proxied func(host string) bool
}

// proxied is Env.Proxied with nil read as "no proxy".
func (e Env) proxied(host string) bool { return e.Proxied != nil && e.Proxied(host) }

type Result struct {
	Status     string
	DurationMS int64
	Detail     string
	// TLSExpiresAt is set by the HTTP kind for HTTPS targets, nil otherwise;
	// the runner stores it on the monitor as today.
	TLSExpiresAt *time.Time
}

type Kind interface {
	Name() string
	Label() string
	Fields() []Field
	Validate(cfg map[string]string) error
	Target(cfg map[string]string) string
	Probe(ctx context.Context, env Env, cfg map[string]string) Result
}

var registry = map[string]Kind{}

// Register adds a kind to the package registry. Called from an init() in
// the file that implements the kind — see kind_http.go. Panics on an
// invalid or duplicate name, a field key kissops-cli apply's monitor YAML
// already owns (name, every, grace), or a kind with no required field, all
// of which are programming errors caught the first time the package is
// imported, never a runtime condition.
func Register(k Kind) {
	n := k.Name()
	if n == "" || n == "cron" {
		panic("probes: invalid kind name " + n)
	}
	if _, dup := registry[n]; dup {
		panic("probes: duplicate kind " + n)
	}
	hasRequired := false
	// name, every and grace are the monitor's own YAML keys in kissops-cli apply;
	// a field with one of those keys could not be expressed there.
	for _, f := range k.Fields() {
		if f.Key == "name" || f.Key == "every" || f.Key == "grace" {
			panic("probes: kind " + n + " uses reserved field key " + f.Key)
		}
		if f.Required {
			hasRequired = true
		}
	}
	// apiclient.MonitorReq.Config, which kissops-cli apply builds from this
	// kind's Fields, is an omitempty JSON field: the server keeps a
	// monitor's existing config when an update omits it, rather than
	// clearing it (internal/web/handlers/monitors_api.go, Update). A kind
	// with no required field could have a Config that legitimately encodes
	// as empty once Validate accepts it, and apply could then never clear
	// that config through a normal update. Requiring at least one field
	// closes this off: Validate always refuses an empty Config.
	if !hasRequired {
		panic("probes: kind " + n + " has no required field")
	}
	registry[n] = k
}

// Lookup returns the registered kind by name, or reports it is not one.
func Lookup(name string) (Kind, bool) { k, ok := registry[name]; return k, ok }

// Kinds returns every registered kind, sorted by name — not registration
// order, which follows Go's init() order across the files that register a
// kind (alphabetical by filename) and so has no meaning of its own. Sorting
// here means every caller that lists kinds — kissops-cli apply's validator and
// generated JSON Schema, the monitor form's kind tabs, the CLI — agrees with
// every other, without each sorting on its own.
func Kinds() []Kind {
	names := slices.Sorted(maps.Keys(registry))
	out := make([]Kind, 0, len(names))
	for _, n := range names {
		out = append(out, registry[n])
	}
	return out
}

// TestEnv dials and resolves directly, for kind tests against local
// listeners — never for production, which always goes through WithPolicy.
func TestEnv() Env {
	d := &net.Dialer{}
	return Env{Dial: d.DialContext, LookupHost: net.DefaultResolver.LookupHost, HTTP: http.DefaultClient, Timeout: 5 * time.Second}
}

// unresolvedVarPattern matches a value that is exactly one ${NAME}
// placeholder — kissops-cli apply's own var syntax (internal/apply's varRe). A
// field holding one is a legitimate future value ValidateFields cannot see
// yet: `kissops-cli validate` calls a kind's Validate before apply.Load ever
// substitutes it (Load is called with allowMissing so unresolved
// placeholders stay in the config as text), and rejecting it there would
// make every generic-kind field that references a variable un-validatable
// offline. Kept as its own pattern (not exported) rather than importing
// internal/apply, which would create an import cycle back into this package.
var unresolvedVarPattern = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

// ValidateFields is the generic check every kind can call first: required
// fields present, selects within options, hostports and numbers well-formed.
// A value that is exactly one ${NAME} reference is accepted for any type —
// kissops-cli apply resolves it before a live server ever sees it — but still
// counts as "present" for a required field.
func ValidateFields(fields []Field, cfg map[string]string) error {
	for _, f := range fields {
		v := strings.TrimSpace(cfg[f.Key])
		if v == "" {
			if f.Required {
				return fmt.Errorf("%s is required", f.Label)
			}
			continue
		}
		if unresolvedVarPattern.MatchString(v) {
			continue
		}
		switch f.Type {
		case "select":
			if !slices.Contains(f.Options, v) {
				return fmt.Errorf("%s must be one of %s", f.Label, strings.Join(f.Options, ", "))
			}
		case "hostport":
			if _, _, err := net.SplitHostPort(v); err != nil {
				return fmt.Errorf("%s must be host:port", f.Label)
			}
		case "number":
			if _, err := strconv.Atoi(v); err != nil {
				return fmt.Errorf("%s must be a number", f.Label)
			}
		}
	}
	return nil
}

// RejectLiteralVarRefs returns an error naming the first field whose value is
// exactly one ${NAME} reference. ValidateFields' own acceptance of that shape
// (above) exists for `kissops-cli validate`'s offline check, which runs before
// apply.Load ever substitutes the variable; a live server create/update path
// — the HTML form and the JSON API — always receives already-resolved
// values, so a literal reference reaching it is a user mistake (a form field
// or an API caller typing kissops.yaml syntax by hand), not a legitimate
// future value. Left unrejected, ValidateFields would accept it, the monitor
// would be stored, and the runner would fail every probe against the literal
// string forever. Callers run this alongside a kind's own Validate at
// create/update time only — never at probe time, where the config is
// whatever was actually stored.
func RejectLiteralVarRefs(fields []Field, cfg map[string]string) error {
	for _, f := range fields {
		if unresolvedVarPattern.MatchString(strings.TrimSpace(cfg[f.Key])) {
			return fmt.Errorf("%s: variable references are only valid in kissops.yaml", f.Label)
		}
	}
	return nil
}
