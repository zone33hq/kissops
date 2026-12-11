// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"reflect"
	"strings"
	"testing"
)

func TestLoad_NotifyTargets(t *testing.T) {
	cfg := mustLoad(t, `project: shop
alerts:
  notify:
    - email: oncall@acme.io
    - slack: ${SLACK_WEBHOOK_URL}
    - discord: "${DISCORD_URL}"
    - teams: ${TEAMS_URL}
    - webhook: ${HOOK}
    - oncall: Backend Team
`, map[string]string{
		"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T0/B0/SECRET",
		"DISCORD_URL":       "https://discord.com/api/webhooks/1/SECRET",
		"TEAMS_URL":         "https://acme.webhook.office.com/SECRET",
		"HOOK":              "http://hooks.internal:8080/kissops",
	})
	want := []NotifyTarget{
		{Kind: "email", Value: "oncall@acme.io", Line: 4},
		{Kind: "slack", Value: "https://hooks.slack.com/services/T0/B0/SECRET", Line: 5},
		{Kind: "discord", Value: "https://discord.com/api/webhooks/1/SECRET", Line: 6},
		{Kind: "teams", Value: "https://acme.webhook.office.com/SECRET", Line: 7},
		{Kind: "webhook", Value: "http://hooks.internal:8080/kissops", Line: 8},
		{Kind: "oncall", Value: "Backend Team", Line: 9},
	}
	if cfg.Alerts == nil || cfg.Alerts.Notify == nil || !reflect.DeepEqual(*cfg.Alerts.Notify, want) {
		t.Fatalf("notify = %+v\nwant %+v", cfg.Alerts, want)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}

	for _, tc := range []struct {
		name, src string
		managed   bool
	}{
		{"absent", "project: shop\nalerts:\n  routing_keys: [ci]\n", false},
		{"without a value", "project: shop\nalerts:\n  notify:\n", false},
		{"empty list", "project: shop\nalerts:\n  notify: []\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustLoad(t, tc.src, nil)
			if got := cfg.Alerts != nil && cfg.Alerts.Notify != nil; got != tc.managed {
				t.Errorf("notify managed = %v, want %v", got, tc.managed)
			}
		})
	}
}

func TestLoad_NotifyOneKeyPerItem(t *testing.T) {
	const secret = "https://hooks.slack.com/services/T0/B0/SECRET"
	for _, tc := range []struct {
		name, item, want string
	}{
		{"two keys", "{email: oncall@acme.io, slack: '" + secret + "'}", "line 4: alerts.notify item must have exactly one key: " + notifyKindList()},
		{"no key", "{}", "line 4: alerts.notify item must have exactly one key: " + notifyKindList()},
		{"unknown key", "sms: " + secret, `line 4: alerts.notify item has unknown key "sms": want ` + notifyKindList()},
		{"a bare value", secret, "line 4: alerts.notify item must be a mapping with one key, such as `email: oncall@example.com`"},
		{"a list value", "slack: ['" + secret + "']", "line 4: alerts.notify item slack must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "project: shop\nalerts:\n  notify:\n    - " + tc.item + "\n"
			cfg, _, err := Load([]byte(src), mapLookup(nil), false)
			if err == nil {
				t.Fatalf("Load = %+v, want an error", cfg)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %q\nwant it to contain %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Errorf("the error shows the value: %q", err)
			}
		})
	}

	t.Run("every bad item is reported", func(t *testing.T) {
		_, _, err := Load([]byte("project: shop\nalerts:\n  notify:\n    - sms: x\n    - {}\n    - email: oncall@acme.io\n"), mapLookup(nil), false)
		for _, want := range []string{`line 4: alerts.notify item has unknown key "sms"`, "line 5: alerts.notify item must have exactly one key"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want it to contain %q", err, want)
			}
		}
	})
}

func TestLoad_NotifyLiteralSecretRejected(t *testing.T) {
	vars := map[string]string{"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T0/B0/SECRET", "HOOK": "https://hooks.example.com/SECRET"}
	for _, tc := range []struct {
		name, item, want string
	}{
		{"slack", "slack: https://hooks.slack.com/services/T0/B0/LITERAL", "alerts.notify[0].slack must reference a variable such as ${SLACK_WEBHOOK_URL}: kissops.yaml is meant to be committed"},
		{"discord", "discord: https://discord.com/api/webhooks/1/LITERAL", "alerts.notify[0].discord must reference a variable such as ${DISCORD_WEBHOOK_URL}: kissops.yaml is meant to be committed"},
		{"teams", "teams: https://acme.webhook.office.com/LITERAL", "alerts.notify[0].teams must reference a variable such as ${TEAMS_WEBHOOK_URL}: kissops.yaml is meant to be committed"},
		{"webhook", "webhook: https://hooks.example.com/LITERAL", "alerts.notify[0].webhook must reference a variable such as ${WEBHOOK_URL}: kissops.yaml is meant to be committed"},
		{"a variable inside a literal", "webhook: https://hooks.example.com/${HOOK}", "alerts.notify[0].webhook must reference a variable such as ${WEBHOOK_URL}"},
		{"two variables", "slack: ${SLACK_WEBHOOK_URL}${HOOK}", "alerts.notify[0].slack must reference a variable such as ${SLACK_WEBHOOK_URL}"},
		{"empty", `slack: ""`, "alerts.notify[0].slack must reference a variable such as ${SLACK_WEBHOOK_URL}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, allowMissing := range []bool{false, true} {
				cfg, _, err := Load([]byte("project: shop\nalerts:\n  notify:\n    - "+tc.item+"\n"), mapLookup(vars), allowMissing)
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				err = cfg.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Validate = %v\nwant it to contain %q", err, tc.want)
				}
				if strings.Contains(err.Error(), "LITERAL") || strings.Contains(err.Error(), "SECRET") {
					t.Errorf("the error shows the value: %q", err)
				}
			}
		})
	}

	t.Run("a quoted reference is a reference", func(t *testing.T) {
		cfg := mustLoad(t, "project: shop\nalerts:\n  notify:\n    - slack: \"${SLACK_WEBHOOK_URL}\"\n    - webhook: '${HOOK}'\n", vars)
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate: %v", err)
		}
	})
	t.Run("an unresolved reference is not checked further", func(t *testing.T) {
		cfg, missing, err := Load([]byte("project: shop\nalerts:\n  notify:\n    - slack: ${SLACK_WEBHOOK_URL}\n"), mapLookup(nil), true)
		if err != nil || len(missing) != 1 {
			t.Fatalf("Load = %v, missing %v", err, missing)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate: %v", err)
		}
	})
	t.Run("the variable's value must be a URL", func(t *testing.T) {
		cfg := mustLoad(t, "project: shop\nalerts:\n  notify:\n    - email: oncall@acme.io\n    - teams: ${TEAMS}\n", map[string]string{"TEAMS": "acme.webhook.office.com/SECRET"})
		err := cfg.Validate()
		want := "alerts.notify[1].teams must be an http:// or https:// URL"
		if err == nil || err.Error() != want {
			t.Errorf("Validate = %v, want %q", err, want)
		}
	})
}

func TestValidate_NotifyAndPolicyExclusive(t *testing.T) {
	const exclusive = "alerts.notify and alerts.policy cannot be used together: notify links the project to its own managed policy"
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"notify alone", "project: shop\nalerts:\n  notify:\n    - email: oncall@acme.io\n", nil},
		{"policy alone", "project: shop\nalerts:\n  policy: Backend\n", nil},
		{"both", "project: shop\nalerts:\n  policy: Backend\n  notify:\n    - email: oncall@acme.io\n", []string{exclusive}},
		{"both, policy unresolved", "project: shop\nalerts:\n  policy: ${POLICY}\n  notify:\n    - oncall: Backend Team\n", []string{exclusive}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := Load([]byte(tc.src), mapLookup(nil), true)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			wantErrors(t, cfg.Validate(), tc.want...)
		})
	}
	c := valid()
	c.Alerts = &Alerts{Policy: "Backend", Notify: &[]NotifyTarget{{Kind: "oncall", Value: "Backend Team"}}}
	wantErrors(t, c.Validate(), exclusive)
}

func TestValidate_NotifyRules(t *testing.T) {
	c := valid()
	c.Alerts.Notify = &[]NotifyTarget{
		{Kind: "email", Value: "oncall.acme.io"},
		{Kind: "oncall", Value: ""},
		{Kind: "email", Value: "oncall@acme.io"},
		{Kind: "email", Value: "oncall@acme.io"},
		{Kind: "oncall", Value: "Backend Team"},
		{Kind: "oncall", Value: "Backend Team"},
		{Kind: "slack", Value: "https://hooks.slack.com/services/T0/B0/SECRET"},
		{Kind: "slack", Value: "https://hooks.slack.com/services/T0/B0/SECRET"},
		{Kind: "email", Value: "${EMAIL}"},
		{Kind: "email", Value: "${EMAIL}"},
	}
	err := c.Validate()
	wantErrors(t, err,
		"alerts.notify[0].email must be an email address",
		"alerts.notify[1].oncall must not be empty",
		"alerts.notify[3] repeats alerts.notify[2]",
		"alerts.notify[5] repeats alerts.notify[4]",
		"alerts.notify[7] repeats alerts.notify[6]",
	)
	if err != nil && (strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "acme.io")) {
		t.Errorf("an error shows a notify value: %q", err)
	}
	if err != nil && strings.Contains(err.Error(), "notify[9]") {
		t.Errorf("unresolved values are compared: %q", err)
	}
}

// Ruling 23: a notify list that is present but empty would manage a policy
// that pages nobody, silently. Only a key without a value leaves notify
// unmanaged.
func TestValidate_NotifyEmptyListRejected(t *testing.T) {
	const empty = "alerts.notify needs at least one target — remove the key to stop managing notifications"
	if err := mustLoad(t, "project: shop\nalerts:\n  notify: []\n", nil).Validate(); err == nil || err.Error() != empty {
		t.Errorf("Validate = %v, want exactly %q", err, empty)
	}
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"empty list beside routing keys", "project: shop\nalerts:\n  notify: []\n  routing_keys: [ci]\n", []string{empty}},
		{"key without a value is unmanaged", "project: shop\nalerts:\n  notify:\n", nil},
		{"one target", "project: shop\nalerts:\n  notify:\n    - oncall: Backend Team\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantErrors(t, mustLoad(t, tc.src, nil).Validate(), tc.want...)
		})
	}
	c := valid()
	c.Alerts.Notify = &[]NotifyTarget{}
	wantErrors(t, c.Validate(), empty)

	t.Run("the schema agrees", func(t *testing.T) {
		props, _ := loadSchema(t)["properties"].(map[string]any)
		alerts, _ := props["alerts"].(map[string]any)
		alertProps, _ := alerts["properties"].(map[string]any)
		notify, _ := alertProps["notify"].(map[string]any)
		if notify["minItems"] != 1.0 {
			t.Errorf("schema.json alerts.notify minItems = %v, want 1", notify["minItems"])
		}
	})
}

// TestNotifyTarget_ParamShapeErrors covers the two shape mistakes a params
// preset (ntfy, url_fixed) and a scalar preset (mattermost, pasted-URL) can
// each only make the other way: a scalar where ntfy wants a mapping, and a
// mapping where mattermost wants a scalar.
func TestNotifyTarget_ParamShapeErrors(t *testing.T) {
	t.Run("a url_fixed preset given a scalar", func(t *testing.T) {
		err := validateSrc(t, "project: shop\nalerts:\n  notify:\n    - ntfy: https://ntfy.sh/ops\n")
		want := "alerts.notify[0].ntfy takes a mapping of server, topic, token"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate = %v, want it to contain %q", err, want)
		}
	})
	t.Run("a url_fixed preset given no value", func(t *testing.T) {
		err := validateSrc(t, "project: shop\nalerts:\n  notify:\n    - ntfy:\n")
		want := "alerts.notify[0].ntfy takes a mapping of server, topic, token"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate = %v, want it to contain %q", err, want)
		}
	})
	t.Run("a pasted-URL preset given a mapping is a Load-time error", func(t *testing.T) {
		_, _, err := Load([]byte("project: shop\nalerts:\n  notify:\n    - mattermost: {url: https://example.com}\n"), mapLookup(nil), false)
		want := "alerts.notify item mattermost must be a string"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Load = %v, want it to contain %q", err, want)
		}
	})
}

func TestNotifyTarget_RequiredParamMissing(t *testing.T) {
	err := validateSrc(t, "project: shop\nalerts:\n  notify:\n    - ntfy: {server: https://ntfy.sh}\n")
	want := "alerts.notify[0].ntfy.topic is required"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Validate = %v, want it to contain %q", err, want)
	}
	t.Run("a required param with a preset default may be omitted", func(t *testing.T) {
		if err := validateSrc(t, "project: shop\nalerts:\n  notify:\n    - ntfy: {topic: ops}\n"); err != nil {
			t.Errorf("Validate: %v, want ntfy's server (required, with a default) to be optional", err)
		}
	})
	t.Run("an optional secret param may be left out", func(t *testing.T) {
		if err := validateSrc(t, "project: shop\nalerts:\n  notify:\n    - ntfy: {server: https://ntfy.sh, topic: ops}\n"); err != nil {
			t.Errorf("Validate: %v, want ntfy's token (optional) to be omittable", err)
		}
	})
}

// TestNotifyTarget_ParamsDedup checks that channelTag — and so alerts.notify's
// duplicate-target rule — treats a changed param as a different target, and
// the exact same params (in any key order) as a repeat.
func TestNotifyTarget_ParamsDedup(t *testing.T) {
	vars := map[string]string{"NTFY_TOKEN": "tok"}
	t.Run("a different topic is not a duplicate", func(t *testing.T) {
		cfg := loadWithEnv(t, "project: shop\nalerts:\n  notify:\n    - ntfy: {server: https://ntfy.sh, topic: ops}\n    - ntfy: {server: https://ntfy.sh, topic: dev}\n", vars)
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate: %v, want two distinct topics accepted", err)
		}
	})
	t.Run("the same params, keys in another order, is a duplicate", func(t *testing.T) {
		cfg := loadWithEnv(t, "project: shop\nalerts:\n  notify:\n    - ntfy: {server: https://ntfy.sh, topic: ops}\n    - ntfy: {topic: ops, server: https://ntfy.sh}\n", vars)
		err := cfg.Validate()
		want := "alerts.notify[1] repeats alerts.notify[0]"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate = %v, want it to contain %q", err, want)
		}
	})
}
