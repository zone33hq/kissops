// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package-level build provenance, set with -ldflags -X at link time.
//
// These are vars rather than constants and they are injected rather than
// discovered on purpose: .dockerignore excludes .git/, so
// debug.ReadBuildInfo() reports no vcs.revision in any container build —
// which is every build a customer runs. The stdlib path silently yields
// nothing exactly where it matters, so the Makefile and the Dockerfile
// supply the values.
package app

var (
	Version   = "dev"
	Commit    = "dev"
	BuildTime = "dev"
)

// BuildMeta is the provenance triple, as reported to an operator.
type BuildMeta struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// BuildInfo returns what this binary was linked as.
func BuildInfo() BuildMeta { return BuildMeta{Version: Version, Commit: Commit, BuildTime: BuildTime} }

// String renders the triple for a log line: "1.4.0 (a1b2c3d, 2026-09-12T10:00:00Z)".
func (b BuildMeta) String() string { return b.Version + " (" + b.Commit + ", " + b.BuildTime + ")" }
