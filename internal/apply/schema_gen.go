// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/probes"
)

// renderSchema builds schema.json: everything but alerts.notify.items is the
// literal template below, hand-written the way schema.json always was;
// alerts.notify.items is generated from notifyKinds and the preset registry,
// so a preset kissops adds or changes shows up in schema.json without a hand
// edit. schema.json is the committed output of this function —
// TestSchema_ListsPresets fails with a diff if it drifts, and
// `go test ./internal/apply -run TestSchema -update` regenerates it.
func renderSchema() []byte {
	items, err := json.MarshalIndent(notifyItemsSchema(), notifyItemsIndent, "  ")
	if err != nil {
		panic("apply: renderSchema: " + err.Error())
	}
	out := strings.Replace(schemaTemplate, "@@NOTIFY_ITEMS@@", string(items), 1)
	out = strings.Replace(out, "@@GENERIC_MONITOR_KINDS@@", renderGenericMonitorKinds(), 1)
	return []byte(out)
}

// notifyItemsIndent is the indentation alerts.notify.items sits at in
// schemaTemplate: the prefix json.MarshalIndent gives every line but the
// first, so the generated block lines up with the hand-written text around
// it.
const notifyItemsIndent = "          "

// genericMonitorKindsIndent is the indentation monitors.properties' entries
// sit at in schemaTemplate — where uptime and cron sit, and where tcp, dns
// and every later kind join them.
const genericMonitorKindsIndent = "        "

// genericMonitorDurationPattern is durationPattern in schema_test.go,
// repeated here (schema_gen.go builds schema.json, schema_test.go only
// checks it, and importing a _test.go identifier from non-test code is not
// possible) — the same pattern every other every/grace field in
// schemaTemplate already carries verbatim.
const genericMonitorDurationPattern = `^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$`

// varRefPattern is the ${NAME} placeholder alternative every select field of
// a generic monitor kind accepts alongside its own enum — byte-identical to
// the hand-written uptime "method" property's pattern in schemaTemplate and
// to the variable alternative inside genericMonitorDurationPattern, so a
// contributor reading schema.json sees one pattern, not three near-misses.
const varRefPattern = `\$\{[A-Za-z_][A-Za-z0-9_]*\}`

// renderGenericMonitorKinds builds the monitors.<kind> properties but uptime
// and cron, as raw JSON text: ",\n" then one "kind": {...} per
// genericMonitorKinds(), indented to sit right after cron's closing brace in
// schemaTemplate. "" when the registry adds nothing beyond uptime.
func renderGenericMonitorKinds() string {
	var b strings.Builder
	for _, kind := range genericMonitorKinds() {
		obj, err := json.MarshalIndent(monitorKindSchemaFor(kind), genericMonitorKindsIndent, "  ")
		if err != nil {
			panic("apply: renderSchema: " + err.Error())
		}
		key, err := json.Marshal(kind)
		if err != nil {
			panic("apply: renderSchema: " + err.Error())
		}
		fmt.Fprintf(&b, ",\n%s%s: %s", genericMonitorKindsIndent, key, obj)
	}
	return b.String()
}

// monitorKindSchema is the JSON Schema of one monitors.<kind> property: an
// array of objects with name, every, grace (the properties every
// GenericMonitor shares) and the kind's own fields.
type monitorKindSchema struct {
	Description string            `json:"description"`
	Type        string            `json:"type"`
	Items       monitorItemSchema `json:"items"`
}

// monitorItemSchema is the JSON Schema of one monitors.<kind> list item.
type monitorItemSchema struct {
	Type                 string                 `json:"type"`
	AdditionalProperties bool                   `json:"additionalProperties"`
	Required             []string               `json:"required"`
	Properties           map[string]fieldSchema `json:"properties"`
}

// fieldSchema is the JSON Schema of one property of a monitors.<kind> item:
// name, every, grace, or one of the kind's own probes.Field values — every
// one of them a string in kissops.yaml (a number or duration included, so a
// ${NAME} placeholder is always accepted too).
type fieldSchema struct {
	Description string         `json:"description"`
	Type        string         `json:"type"`
	MinLength   int            `json:"minLength,omitempty"`
	Pattern     string         `json:"pattern,omitempty"`
	AnyOf       []enumOrVarRef `json:"anyOf,omitempty"`
}

// enumOrVarRef is one alternative of a select field's anyOf: either its own
// enum of options, or a ${NAME} reference kissops-cli apply resolves before a
// live server ever validates the field for real — the same accommodation
// probes.ValidateFields makes at runtime (see kind.go's unresolvedVarPattern).
type enumOrVarRef struct {
	Enum    []string `json:"enum,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
}

// monitorKindSchemaFor builds one monitors.<kind> property.
func monitorKindSchemaFor(kind string) monitorKindSchema {
	k, _ := probes.Lookup(kind)
	props := map[string]fieldSchema{
		"name": {
			Description: "Monitor name, unique across every monitor kind.",
			Type:        "string", MinLength: 1,
		},
		"every": {
			Description: "How often the probe runs, in whole seconds, e.g. 90s, 1h or 24h. Default: 1m.",
			Type:        "string", Pattern: genericMonitorDurationPattern,
		},
		"grace": {
			Description: "How late a check may be before an alert opens, in whole seconds, e.g. 5m. Default: 30s.",
			Type:        "string", Pattern: genericMonitorDurationPattern,
		},
	}
	required := []string{"name"}
	for _, f := range k.Fields() {
		fs := fieldSchema{Type: "string", Description: cmp.Or(f.Help, f.Label)}
		if f.Type == "select" {
			fs.AnyOf = []enumOrVarRef{{Enum: f.Options}, {Pattern: varRefPattern}}
		}
		props[f.Key] = fs
		if f.Required {
			required = append(required, f.Key)
		}
	}
	return monitorKindSchema{
		Description: k.Label() + " monitors.",
		Type:        "array",
		Items: monitorItemSchema{
			Type: "object", AdditionalProperties: false,
			Required: required, Properties: props,
		},
	}
}

// backtick lets schemaTemplate hold a literal ` character: a Go raw string
// cannot contain one itself.
const backtick = "`"

// itemsSchema is the JSON Schema of one alerts.notify item: a closed object
// naming exactly one of notifyKinds.
type itemsSchema struct {
	Description          string                `json:"description"`
	Type                 string                `json:"type"`
	AdditionalProperties bool                  `json:"additionalProperties"`
	MinProperties        int                   `json:"minProperties"`
	MaxProperties        int                   `json:"maxProperties"`
	Properties           map[string]kindSchema `json:"properties"`
}

// kindSchema is the JSON Schema of one notify kind's value: a string for a
// scalar kind (email, oncall, webhook, or a pasted-URL preset such as
// slack), or an object of params for a preset that has them (such as ntfy).
type kindSchema struct {
	Description          string                 `json:"description"`
	Type                 string                 `json:"type"`
	Pattern              string                 `json:"pattern,omitempty"`
	MinLength            int                    `json:"minLength,omitempty"`
	AdditionalProperties *bool                  `json:"additionalProperties,omitempty"`
	Properties           map[string]paramSchema `json:"properties,omitempty"`
	Required             []string               `json:"required,omitempty"`
}

// paramSchema is the JSON Schema of one param of a url_fixed preset.
type paramSchema struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	Pattern     string `json:"pattern,omitempty"`
}

// notifyItemsSchema builds the alerts.notify.items object: one property per
// notifyKinds.
func notifyItemsSchema() itemsSchema {
	kinds := notifyKinds()
	props := make(map[string]kindSchema, len(kinds))
	for _, kind := range kinds {
		props[kind] = kindSchemaFor(kind)
	}
	return itemsSchema{
		Description:          "One target: a mapping with exactly one key.",
		Type:                 "object",
		AdditionalProperties: false,
		MinProperties:        1,
		MaxProperties:        1,
		Properties:           props,
	}
}

// kindSchemaFor builds one notify kind's property: a string for a scalar
// kind, an object of params for a preset that has them.
func kindSchemaFor(kind string) kindSchema {
	preset := notifiers.PresetByID(kind)
	if len(preset.Params) == 0 {
		return scalarKindSchema(kind, preset)
	}
	props := make(map[string]paramSchema, len(preset.Params))
	var required []string
	for _, p := range preset.Params {
		desc := p.Help
		if desc == "" {
			desc = p.Label
		}
		ps := paramSchema{Type: "string", Description: desc}
		if p.Secret {
			ps.Pattern = exactVarRe.String()
		}
		props[p.Key] = ps
		if p.Required {
			required = append(required, p.Key)
		}
	}
	slices.Sort(required)
	return kindSchema{
		Description:          preset.Description,
		Type:                 "object",
		AdditionalProperties: boolPtr(false),
		Properties:           props,
		Required:             required,
	}
}

// scalarKindSchema builds a scalar notify kind's property: email, oncall and
// webhook (the custom preset) are hand-described; every other kind is a
// pasted-URL preset, always exactly one ${NAME} reference.
func scalarKindSchema(kind string, preset notifiers.Preset) kindSchema {
	switch kind {
	case "email":
		return kindSchema{Description: "Email address to notify.", Type: "string", Pattern: "(@|" + varRe.String() + ")"}
	case "oncall":
		return kindSchema{Description: "Name of an existing on-call rotation: whoever is on call is notified by email.", Type: "string", MinLength: 1}
	case "webhook":
		return kindSchema{
			Description: "URL of your own webhook, called for each alert, as a variable such as ${WEBHOOK_URL}: kissops.yaml is meant to be committed, the URL is a secret.",
			Type:        "string", Pattern: exactVarRe.String(),
		}
	default:
		return kindSchema{
			Description: fmt.Sprintf("%s webhook URL, as a variable such as ${%s}: kissops.yaml is meant to be committed, the URL is a secret.", preset.Label, webhookVariable(kind)),
			Type:        "string", Pattern: exactVarRe.String(),
		}
	}
}

func boolPtr(b bool) *bool { return &b }

// schemaTemplate is schema.json with one hole, @@NOTIFY_ITEMS@@, filled by
// notifyItemsSchema.
const schemaTemplate = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "kissops.yaml",
  "description": "KissOPS monitoring as code, applied with ` + backtick + `kissops-cli apply` + backtick + `. Values may reference ${NAME} variables, read from the shell, then from a .env file next to kissops.yaml.",
  "type": "object",
  "additionalProperties": false,
  "required": ["project"],
  "properties": {
    "project": {
      "description": "Project slug: lowercase letters, digits and dashes. The project is created on the first apply if it does not exist.",
      "type": "string",
      "pattern": "^([a-z0-9][a-z0-9-]*|.*\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}.*)$"
    },
    "name": {
      "description": "Display name, used only when the project is created. Default: the slug.",
      "type": "string"
    },
    "monitors": {
      "description": "Uptime and cron monitors. A list you declare is managed: monitors of that kind it does not name are reported, and deleted with --prune. Omit a list to leave that kind untouched.",
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "uptime": {
          "description": "HTTP checks KissOPS runs against your URLs every minute.",
          "type": "array",
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["name", "url"],
            "properties": {
              "name": {
                "description": "Monitor name, unique across uptime and cron monitors.",
                "type": "string",
                "minLength": 1
              },
              "url": {
                "description": "URL to check. Must start with http:// or https://.",
                "type": "string",
                "pattern": "^(https?://|.*\\$\\{[A-Za-z_][A-Za-z0-9_]*\\})"
              },
              "timeout": {
                "description": "Request timeout in whole seconds, from 1s to 30s. Default: 10s.",
                "type": "string",
                "pattern": "^(\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}|([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$"
              },
              "expected_status": {
                "description": "HTTP status that counts as up. Default: 200.",
                "type": "integer",
                "minimum": 100,
                "maximum": 599
              },
              "method": {
                "description": "HTTP method: GET, HEAD or POST. Default: GET.",
                "type": "string",
                "anyOf": [
                  {"enum": ["GET", "HEAD", "POST"]},
                  {"pattern": "\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}"}
                ]
              },
              "body_contains": {
                "description": "Text the response body must contain. Default: the body is not checked.",
                "type": "string"
              }
            }
          }
        },
        "cron": {
          "description": "Heartbeat monitors: your job pings KissOPS, and a late ping opens an alert.",
          "type": "array",
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["name", "every", "grace"],
            "properties": {
              "name": {
                "description": "Monitor name, unique across uptime and cron monitors. The job pings /v1/ping/<name>.",
                "type": "string",
                "minLength": 1
              },
              "every": {
                "description": "How often the job pings, in whole seconds, e.g. 90s, 1h or 24h.",
                "type": "string",
                "pattern": "^(\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}|([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$"
              },
              "grace": {
                "description": "How late a ping may be before an alert opens, in whole seconds, e.g. 5m. Must be greater than 0.",
                "type": "string",
                "pattern": "^(\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}|([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$"
              }
            }
          }
        }@@GENERIC_MONITOR_KINDS@@
      }
    },
    "backups": {
      "description": "Expected backups. A declared list is managed: backup schedules it does not name are reported, and deleted with --prune. Omit it to leave backup schedules untouched.",
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["source", "every"],
        "properties": {
          "source": {
            "description": "Backup source, as named in the backup's reports. Unique.",
            "type": "string",
            "minLength": 1
          },
          "every": {
            "description": "How often a backup report is expected, in whole seconds, e.g. 4h or 24h.",
            "type": "string",
            "pattern": "^(\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}|([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$"
          },
          "grace": {
            "description": "Extra delay before a missing backup opens an alert, in whole seconds, e.g. 30m. Default: 0.",
            "type": "string",
            "pattern": "^(\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}|([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$"
          }
        }
      }
    },
    "alerts": {
      "description": "How the project's alerts are routed: to the targets of notify, or to an existing policy.",
      "type": "object",
      "additionalProperties": false,
      "not": {"required": ["policy", "notify"]},
      "properties": {
        "policy": {
          "description": "Name of an existing escalation policy to link to the project. Omit it to leave the project's policy unchanged. Cannot be combined with notify.",
          "type": "string",
          "minLength": 1
        },
        "notify": {
          "description": "Who is notified, at once, when the project opens an alert: at least one target. KissOPS keeps a policy named kissops:<project> with these targets and links the project to it; each email or webhook gets a channel named kissops:<project>:<kind>:<hash>, deleted once it is no longer listed. Objects named kissops:* are managed by kissops.yaml: edits made to them in the UI are overwritten on the next apply. Omit it to leave the project's policy unchanged. Cannot be combined with policy.",
          "type": "array",
          "minItems": 1,
          "items": @@NOTIFY_ITEMS@@
        },
        "routing_keys": {
          "description": "Named routing keys for tools that open alerts (CI, scripts). Each key's token is exported as KISSOPS_ALERT_ROUTING_KEY_<NAME>. A declared list is managed: active keys it does not name are reported, and revoked with --prune.",
          "type": "array",
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1
          }
        }
      }
    },
    "browser": {
      "description": "The project's public DSN for browser SDKs. Present (even empty) means kissops-cli apply keeps one active public key named kissops:browser with these origins and exports it as KISSOPS_PUBLIC_DSN, which is safe to ship in a bundle: it can only send error events, at most 120 a minute, and only from the listed origins. Absent means public keys are not managed.",
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "origins": {
          "description": "Origins the key accepts events from: exact origins (https://app.example.com, port included when non-default) or host wildcards (*.example.com). Empty means any origin.",
          "type": "array",
          "uniqueItems": true,
          "items": {
            "type": "string",
            "pattern": "^(https?://[A-Za-z0-9.-]+(:[0-9]+)?|\\*\\.[A-Za-z0-9.-]+|.*\\$\\{[A-Za-z_][A-Za-z0-9_]*\\}.*)$"
          }
        }
      }
    }
  }
}
`
