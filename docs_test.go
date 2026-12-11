// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package kissops

import (
	"os"
	"path"
	"strings"
	"testing"
)

func TestIntegratingMDIsEmbedded(t *testing.T) {
	if !strings.HasPrefix(IntegratingMD, "# Integrating your application with KissOPS") {
		t.Fatalf("IntegratingMD starts %q", IntegratingMD[:min(60, len(IntegratingMD))])
	}
}

// TestPrivacyMD fails when a SECURITY.md heading PrivacyMD cuts at is renamed.
func TestPrivacyMD(t *testing.T) {
	got := PrivacyMD()
	if !strings.HasPrefix(got, shieldHeading) {
		t.Fatalf("PrivacyMD does not start at %q: %q", shieldHeading, got[:min(80, len(got))])
	}
	for _, want := range []string{lensHeading, "### What Shield does not do", "### What Lens does not do", "‹email:3f9a1c20b4›"} {
		if !strings.Contains(got, want) {
			t.Errorf("PrivacyMD lacks %q", want)
		}
	}
	for _, other := range []string{"## Reporting a vulnerability", "## For operators"} {
		if strings.Contains(got, other) {
			t.Errorf("PrivacyMD includes the unrelated section %q", other)
		}
	}
}

// TestDockerContextKeepsEmbeddedDocs: the image builds ./cmd/kissops-cli, which
// embeds these files through this package; .dockerignore excludes *.md, so a
// later !NAME must bring each one back.
func TestDockerContextKeepsEmbeddedDocs(t *testing.T) {
	raw, err := os.ReadFile(".dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	for _, name := range []string{"INTEGRATING.md", "SECURITY.md"} {
		excluded, included := -1, -1
		for i, l := range lines {
			l = strings.TrimSpace(l)
			switch {
			case l == "!"+name:
				included = i
			case l != "" && !strings.HasPrefix(l, "!") && !strings.HasPrefix(l, "#"):
				if ok, _ := path.Match(l, name); ok {
					excluded = i
				}
			}
		}
		if excluded > included {
			t.Errorf(".dockerignore excludes %s (line %d) with no later !%s: the image build of ./cmd/kissops-cli would fail", name, excluded+1, name)
		}
	}
}

// TestIntegratingMDDocumentsMCP pins the "Connect an AI agent (MCP)" section:
// its anchor, the Claude Code one-liner (byte for byte what `kissops-cli mcp`'s
// own usage text and startup hint print), the generic mcpServers block, the
// offline validation tool, and the commands table row. This is the copy an
// agent reads over kissops://docs/integrating, so it must stay in the file.
func TestIntegratingMDDocumentsMCP(t *testing.T) {
	for _, want := range []string{
		"## Connect an AI agent (MCP)",
		"claude mcp add kissops -e KISSOPS_AGENT_TOKEN=kagt_… -- kissops-cli mcp",
		`"mcpServers"`,
		"kissops_validate_config",
		"(#connect-an-ai-agent-mcp)",
		"| `kissops-cli mcp` |",
	} {
		if !strings.Contains(IntegratingMD, want) {
			t.Errorf("INTEGRATING.md lacks %q", want)
		}
	}
}
