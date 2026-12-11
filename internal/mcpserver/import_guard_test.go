// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"os/exec"
	"strings"
	"testing"
)

// mcpWeightMarkers are import path substrings that only belong in a binary
// that links this package's MCP transport: the go-sdk itself, its OAuth
// dependency, and the segmentio/asm + segmentio/encoding fast-JSON libraries
// it pulls in.
var mcpWeightMarkers = []string{"modelcontextprotocol", "golang.org/x/oauth2", "segmentio"}

// TestNoProductionBinaryLinksTheMCPSDK is load-bearing, not hygiene: none of
// cmd/kissops (the server), cmd/agent or tools/report have any business linking
// an MCP client transport, so none of their dependency trees may contain the
// go-sdk this package wraps, golang.org/x/oauth2, or segmentio/asm +
// segmentio/encoding. Only cmd/kissops-cli (which runs kissops-cli mcp) needs that
// weight.
//
// This checks the invariant that matters — what actually ends up linked into
// each shipped binary — rather than which packages import internal/mcpserver
// directly: a test-only import (internal/e2e's journeys drive this package's
// server over an in-memory transport) never reaches a shipped binary, so it
// is not a violation and needs no special-casing here.
func TestNoProductionBinaryLinksTheMCPSDK(t *testing.T) {
	const module = "github.com/zone33hq/kissops/"
	out, err := exec.Command("go", "list", "-deps",
		module+"cmd/kissops", module+"cmd/agent", module+"tools/report").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		for _, marker := range mcpWeightMarkers {
			if strings.Contains(line, marker) {
				t.Errorf("a production binary (cmd/kissops, cmd/agent or tools/report) depends on %s (matches %q); only cmd/kissops-cli may link the MCP SDK", line, marker)
			}
		}
	}
}
