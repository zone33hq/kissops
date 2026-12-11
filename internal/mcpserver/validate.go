// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"context"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/apply"
)

// ValidateInput is kissops_validate_config's input.
type ValidateInput struct {
	YAML string `json:"yaml" jsonschema:"the full text of a kissops.yaml file"`
}

// ValidateOutput is kissops_validate_config's result.
type ValidateOutput struct {
	Valid     bool     `json:"valid"`
	Errors    []string `json:"errors"`
	Variables []string `json:"variables"`
}

// validateConfig checks kissops.yaml text offline, the way kissops-cli validate
// does (apply.Load, then Config.Validate), with one difference: ${NAME}
// placeholders are never expanded. This process's environment holds the
// agent key, and Validate's messages quote values, so no variable is looked
// up. Placeholders stay unchecked, as kissops-cli validate leaves unset ones, and
// their names are returned in Variables. Nothing is read from disk or sent
// over the network.
func validateConfig(yamlText string) ValidateOutput {
	out := ValidateOutput{Errors: []string{}, Variables: []string{}}
	cfg, vars, err := apply.Load([]byte(yamlText), func(string) (string, bool) { return "", false }, true)
	if err != nil {
		out.Errors = append(out.Errors, err.Error())
		return out
	}
	if len(vars) > 0 {
		out.Variables = vars
	}
	if err := cfg.Validate(); err != nil {
		out.Errors = strings.Split(err.Error(), "\n")
		return out
	}
	out.Valid = true
	return out
}

// addValidateTool registers kissops_validate_config. It is local, so it is
// listed for every key.
func addValidateTool(s *mcp.Server) {
	title := "Validate kissops.yaml"
	mcp.AddTool(s, &mcp.Tool{
		Name:  "kissops_validate_config",
		Title: title,
		Description: "Check the text of a kissops.yaml file offline, as `kissops-cli validate` does: strict fields, slugs, durations, monitors, backups and alerts. " +
			"Runs on this machine and sends nothing to KissOPS. ${NAME} variables are not expanded; their names are returned in variables. " +
			"The JSON Schema is the resource kissops://schema/kissops.yaml.",
		Annotations: &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(bool)},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in ValidateInput) (*mcp.CallToolResult, ValidateOutput, error) {
		return nil, validateConfig(in.YAML), nil
	})
}
