// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/zone33hq/kissops/internal/report"
)

func main() {
	cycloThresh := flag.Int("cyclo-thresh", 10, "cyclomatic complexity threshold")
	cogniThresh := flag.Int("cogni-thresh", 15, "cognitive load threshold")
	flag.Parse()

	rpt, err := report.Analyze(".", *cycloThresh, *cogniThresh)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	report.Print(os.Stdout, rpt)
}
