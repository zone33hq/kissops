// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestValidateConfig(t *testing.T) {
	// The environment holds the agent key; validation must never expand it.
	t.Setenv("KISSOPS_AGENT_TOKEN", unitKey)
	for _, tc := range []struct {
		name, yaml string
		valid      bool
		errPart    string
		vars       []string
	}{
		{"valid, with a variable", "project: shop\nmonitors:\n  uptime:\n    - name: website\n      url: ${APP_URL}\n", true, "", []string{"APP_URL"}},
		{"bad slug", "project: Bad Slug\n", false, "must be a slug", nil},
		{"unknown field", "project: shop\nmonitorz: []\n", false, "monitorz", nil},
		{"never expands the environment", "project: ${KISSOPS_AGENT_TOKEN}\n", true, "", []string{"KISSOPS_AGENT_TOKEN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := validateConfig(tc.yaml)
			if got.Valid != tc.valid || !slices.Equal(got.Variables, tc.vars) {
				t.Errorf("got %+v, want valid=%v variables=%v", got, tc.valid, tc.vars)
			}
			if tc.errPart != "" && !strings.Contains(strings.Join(got.Errors, "\n"), tc.errPart) {
				t.Errorf("errors %q lack %q", got.Errors, tc.errPart)
			}
			if got.Errors == nil || got.Variables == nil {
				t.Errorf("errors and variables must be JSON arrays, never null: %+v", got)
			}
			b, _ := json.Marshal(got)
			if strings.Contains(string(b), unitKey) {
				t.Errorf("the output holds the environment's agent key: %s", b)
			}
		})
	}
}

func TestValidateTool_RunsLocally(t *testing.T) {
	host, seen := fakeAgentAPI(t, nil, nil)
	cs := connect(t, host)
	before := len(seen())
	text, isErr := callTool(t, cs, "kissops_validate_config", map[string]any{"yaml": "project: Bad Slug\n"})
	if isErr || !strings.Contains(text, `"valid":false`) || !strings.Contains(text, "must be a slug") {
		t.Errorf("text = %s (error %v)", text, isErr)
	}
	if len(seen()) != before {
		t.Error("kissops_validate_config called the server")
	}
}
