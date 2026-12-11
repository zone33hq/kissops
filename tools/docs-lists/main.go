// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Command docs-lists prints the notification-channel and monitor-kind lists
// for README.md and FEATURES.md from the registries, or with --check verifies
// both files already carry them. A contributor tool: go run ./tools/docs-lists
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := cmdDocsLists(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "docs-lists: %v\n", err)
		os.Exit(1)
	}
}
