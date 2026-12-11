// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/apply"
)

func TestResources(t *testing.T) {
	host, _ := fakeAgentAPI(t, nil, nil)
	cs := connect(t, host)
	ctx := context.Background()
	list, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, r := range list.Resources {
		uris = append(uris, r.URI)
	}
	slices.Sort(uris)
	if want := []string{"kissops://docs/integrating", "kissops://docs/privacy", "kissops://schema/kissops.yaml"}; !slices.Equal(uris, want) {
		t.Fatalf("resources = %v, want %v", uris, want)
	}
	for uri, ok := range map[string]func(string) bool{
		"kissops://docs/integrating": func(s string) bool { return strings.HasPrefix(s, "# Integrating your application with KissOPS") },
		"kissops://docs/privacy": func(s string) bool {
			return strings.HasPrefix(s, "## Data scrubbing at ingest (Shield)") && strings.Contains(s, "## Pseudonymization for agents (Lens)")
		},
		"kissops://schema/kissops.yaml": func(s string) bool { return s == string(apply.SchemaJSON) },
	} {
		res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err != nil || len(res.Contents) != 1 || res.Contents[0].URI != uri || !ok(res.Contents[0].Text) {
			t.Errorf("%s: err %v, contents %d", uri, err, len(res.Contents))
		}
	}
}
