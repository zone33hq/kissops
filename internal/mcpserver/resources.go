// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	kissops "github.com/zone33hq/kissops"
	"github.com/zone33hq/kissops/internal/apply"
)

// addResources registers the documentation an agent reads on demand: the
// integration guide, what Shield and Lens do and do not do, and the
// kissops.yaml JSON Schema. All three are compiled into the binary.
func addResources(s *mcp.Server) {
	for _, r := range []struct {
		uri, name, title, mime, description string
		text                                func() string
	}{
		{"kissops://docs/integrating", "integrating", "Integrating with KissOPS", "text/markdown",
			"INTEGRATING.md: wiring errors, logs, monitors, host metrics and alerts; kissops.yaml; the CLI; connecting an agent.",
			func() string { return kissops.IntegratingMD }},
		{"kissops://docs/privacy", "privacy", "What Shield and Lens do and do not do", "text/markdown",
			"The credential scrubbing at ingest (Shield) and the pseudonymization of agent responses (Lens), with their documented limits.",
			kissops.PrivacyMD},
		{"kissops://schema/kissops.yaml", "kissops-yaml-schema", "kissops.yaml JSON Schema", "application/schema+json",
			"The JSON Schema of kissops.yaml, the output of `kissops-cli schema`.",
			func() string { return string(apply.SchemaJSON) }},
	} {
		s.AddResource(&mcp.Resource{URI: r.uri, Name: r.name, Title: r.title, MIMEType: r.mime, Description: r.description},
			func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: r.uri, MIMEType: r.mime, Text: r.text()}}}, nil
			})
	}
}
