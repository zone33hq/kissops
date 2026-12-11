// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package kissops holds the repository documents the kissops-cli serves to
// agents through kissops-cli mcp: INTEGRATING.md, and the Shield and Lens
// sections of SECURITY.md. go:embed cannot reach a parent directory, so the
// embed lives here, next to the files. Nothing else belongs in this package.
package kissops

import (
	_ "embed"
	"strings"
)

// IntegratingMD is INTEGRATING.md.
//
//go:embed INTEGRATING.md
var IntegratingMD string

//go:embed SECURITY.md
var securityMD string

// The SECURITY.md headings PrivacyMD cuts at.
const (
	shieldHeading = "## Data scrubbing at ingest (Shield)"
	lensHeading   = "## Pseudonymization for agents (Lens)"
)

// PrivacyMD returns the Shield and Lens sections of SECURITY.md: from the
// Shield heading to the end of the Lens section, which is the next level-2
// heading or the end of the file. It returns "" when a heading is missing;
// TestPrivacyMD fails then.
func PrivacyMD() string {
	start := strings.Index(securityMD, shieldHeading)
	lens := strings.Index(securityMD, lensHeading)
	if start < 0 || lens < start {
		return ""
	}
	end := len(securityMD)
	afterLens := lens + len(lensHeading)
	if i := strings.Index(securityMD[afterLens:], "\n## "); i >= 0 {
		end = afterLens + i + 1
	}
	return strings.TrimSpace(securityMD[start:end]) + "\n"
}
