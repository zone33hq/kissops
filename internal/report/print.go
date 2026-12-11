// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package report

import (
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
)

const separator = "───────────────────────────────────────────────────────────────────"

// Print renders the report to w.
func Print(w io.Writer, rpt *Report) {
	fmt.Fprintln(w, "KissOPS Code Report")
	fmt.Fprintln(w, "=========================")
	fmt.Fprintln(w)

	printPackages(w, rpt)
	printThresholdViolations(w, rpt)
	printTopFunctions(w, rpt)
	printSummary(w, rpt)
}

func printPackages(w io.Writer, rpt *Report) {
	fmt.Fprintln(w, "SLOC by Package")
	fmt.Fprintln(w, separator)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, " %-36s\t%s\t%s\t%s\n", "Package", "Files", "SLOC", "%")
	fmt.Fprintln(tw, separator)
	for _, p := range rpt.Packages {
		pct := 0.0
		if rpt.TotalSLOC > 0 {
			pct = float64(p.SLOC) / float64(rpt.TotalSLOC) * 100
		}
		fmt.Fprintf(tw, " %-36s\t%d\t%d\t%.1f%%\n", p.Path, p.Files, p.SLOC, pct)
	}
	fmt.Fprintln(tw, separator)
	fmt.Fprintf(tw, " %-36s\t%d\t%d\t100.0%%\n", "Total", rpt.TotalFiles, rpt.TotalSLOC)
	tw.Flush()

	if rpt.TestFiles > 0 {
		fmt.Fprintf(w, "\n(%d test files with %d SLOC excluded)\n", rpt.TestFiles, rpt.TestSLOC)
	}
	fmt.Fprintln(w)
}

func printThresholdViolations(w io.Writer, rpt *Report) {
	// Cyclomatic threshold violations
	var cycloViolations []FuncStats
	for _, fn := range rpt.Functions {
		if fn.Cyclomatic > rpt.CycloThresh {
			cycloViolations = append(cycloViolations, fn)
		}
	}
	sort.Slice(cycloViolations, func(i, j int) bool {
		return cycloViolations[i].Cyclomatic > cycloViolations[j].Cyclomatic
	})

	fmt.Fprintf(w, "Functions Exceeding Cyclomatic Complexity Threshold (>%d)\n", rpt.CycloThresh)
	fmt.Fprintln(w, separator)
	if len(cycloViolations) == 0 {
		fmt.Fprintln(w, " None")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, " %-36s\t%-28s\t%s\t%s\n", "Function", "File", "Line", "Cyclo")
		for _, fn := range cycloViolations {
			fmt.Fprintf(tw, " %-36s\t%-28s\t%d\t%d\n", fn.Name, fn.Package+"/"+fn.File, fn.Line, fn.Cyclomatic)
		}
		tw.Flush()
	}
	fmt.Fprintln(w)

	// Cognitive threshold violations
	var cogViolations []FuncStats
	for _, fn := range rpt.Functions {
		if fn.Cognitive > rpt.CogniThresh {
			cogViolations = append(cogViolations, fn)
		}
	}
	sort.Slice(cogViolations, func(i, j int) bool {
		return cogViolations[i].Cognitive > cogViolations[j].Cognitive
	})

	fmt.Fprintf(w, "Functions Exceeding Cognitive Load Threshold (>%d)\n", rpt.CogniThresh)
	fmt.Fprintln(w, separator)
	if len(cogViolations) == 0 {
		fmt.Fprintln(w, " None")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, " %-36s\t%-28s\t%s\t%s\n", "Function", "File", "Line", "Cogni")
		for _, fn := range cogViolations {
			fmt.Fprintf(tw, " %-36s\t%-28s\t%d\t%d\n", fn.Name, fn.Package+"/"+fn.File, fn.Line, fn.Cognitive)
		}
		tw.Flush()
	}
	fmt.Fprintln(w)
}

func printTopFunctions(w io.Writer, rpt *Report) {
	// Sort by cyclomatic desc, take top 10
	sorted := make([]FuncStats, len(rpt.Functions))
	copy(sorted, rpt.Functions)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Cyclomatic != sorted[j].Cyclomatic {
			return sorted[i].Cyclomatic > sorted[j].Cyclomatic
		}
		return sorted[i].Cognitive > sorted[j].Cognitive
	})

	n := 10
	if len(sorted) < n {
		n = len(sorted)
	}
	top := sorted[:n]

	fmt.Fprintln(w, "Top 10 Most Complex Functions")
	fmt.Fprintln(w, separator)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, " %-36s\t%-22s\t%s\t%s\t%s\n", "Function", "Package", "SLOC", "Cyclo", "Cogni")
	for _, fn := range top {
		fmt.Fprintf(tw, " %-36s\t%-22s\t%d\t%d\t%d\n", fn.Name, fn.Package, fn.SLOC, fn.Cyclomatic, fn.Cognitive)
	}
	tw.Flush()
	fmt.Fprintln(w)
}

func printSummary(w io.Writer, rpt *Report) {
	totalFuncs := len(rpt.Functions)
	avgCyclo := 0.0
	avgCogni := 0.0
	cycloOver := 0
	cogniOver := 0

	for _, fn := range rpt.Functions {
		avgCyclo += float64(fn.Cyclomatic)
		avgCogni += float64(fn.Cognitive)
		if fn.Cyclomatic > rpt.CycloThresh {
			cycloOver++
		}
		if fn.Cognitive > rpt.CogniThresh {
			cogniOver++
		}
	}
	if totalFuncs > 0 {
		avgCyclo /= float64(totalFuncs)
		avgCogni /= float64(totalFuncs)
	}

	fmt.Fprintln(w, "Summary")
	fmt.Fprintln(w, separator)
	fmt.Fprintf(w, " Total SLOC (non-test):    %d\n", rpt.TotalSLOC)
	fmt.Fprintf(w, " Total functions:          %d\n", totalFuncs)
	fmt.Fprintf(w, " Avg cyclomatic:           %.1f\n", avgCyclo)
	fmt.Fprintf(w, " Avg cognitive:            %.1f\n", avgCogni)
	fmt.Fprintf(w, " Functions > cyclo %d:     %d\n", rpt.CycloThresh, cycloOver)
	fmt.Fprintf(w, " Functions > cogni %d:     %d\n", rpt.CogniThresh, cogniOver)
	fmt.Fprintln(w, separator)
}
