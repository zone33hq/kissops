// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import (
	"fmt"
	"html/template"
	"strings"
)

// SparklineFloatSVG renders a polyline over float buckets and optionally
// includes a faint top-edge reference line for the chart's max value. Used by
// the host modal — surfaces that want the basic line-only sparkline should
// keep calling SparklineSVGSlice. The withGuides flag adds two cheap reads:
// a 1px max-line at the top edge, and a top-right text label showing the max
// in its native unit. Both stay subtle (low opacity) so they don't compete
// visually with the data line.
func SparklineFloatSVG(values []float64, w, h int, stroke, unit string, withGuides bool) template.HTML {
	return SparklineFloatSVGMarked(values, w, h, stroke, unit, withGuides, nil)
}

// SparklineFloatSVGMarked is SparklineFloatSVG with vertical marker lines, one
// per entry in markers, each a fraction (0..1) of the chart width. The host
// charts use them for redeploys.
//
//nolint:gosec // G203: only numbers and caller-supplied constant colours reach the markup
func SparklineFloatSVGMarked(values []float64, w, h int, stroke, unit string, withGuides bool, markers []float64) template.HTML {
	if stroke == "" {
		stroke = "currentColor"
	}
	if len(values) < 2 {
		return template.HTML(fmt.Sprintf(`<svg width="%d" height="%d"></svg>`, w, h))
	}
	var max float64
	for _, v := range values {
		if v > max {
			max = v
		}
	}
	if max <= 0 {
		max = 1
	}
	n := len(values)
	pts := make([]string, 0, n)
	for i, v := range values {
		x := i * w / (n - 1)
		// y inverted: top of viewBox is 0, bottom is h-1. Use h-2 so the line
		// at max doesn't get clipped by the viewport edge.
		y := h - int(float64(h-2)*v/max) - 1
		pts = append(pts, fmt.Sprintf("%d,%d", x, y))
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg width="%d" height="%d" viewBox="0 0 %d %d" preserveAspectRatio="none">`, w, h, w, h)
	if withGuides {
		// Max reference line at the top. opacity=0.18 picks up against the
		// dark modal background without distracting from the data line.
		fmt.Fprintf(&sb, `<line x1="0" y1="1" x2="%d" y2="1" stroke="%s" stroke-width="0.5" opacity="0.18" stroke-dasharray="2,2"/>`, w, stroke)
	}
	for _, f := range markers {
		if f < 0 || f > 1 {
			continue
		}
		x := f * float64(w)
		fmt.Fprintf(&sb, `<line class="kops-marker" x1="%.1f" y1="0" x2="%.1f" y2="%d" stroke="#f59e0b" stroke-width="1" opacity="0.7" vector-effect="non-scaling-stroke"/>`, x, x, h)
	}
	fmt.Fprintf(&sb, `<polyline fill="none" stroke="%s" stroke-width="1.2" points="%s"/></svg>`, stroke, strings.Join(pts, " "))
	return template.HTML(sb.String())
}

// SparklineSVGSlice is the variable-length variant of SparklineSVG, used by
// surfaces that bucket data per-query (e.g., errors-per-hour over 24h).
//
//nolint:gosec // G203: only numbers and caller-supplied constant colours reach the markup
func SparklineSVGSlice(b []uint32, w, h int, stroke string) template.HTML {
	if stroke == "" {
		stroke = "currentColor"
	}
	if len(b) < 2 {
		return template.HTML(fmt.Sprintf(`<svg width="%d" height="%d"></svg>`, w, h))
	}
	var max uint32 = 1
	for _, v := range b {
		if v > max {
			max = v
		}
	}
	n := len(b)
	pts := make([]string, 0, n)
	for i, v := range b {
		x := i * w / (n - 1)
		y := h - int(uint32(h-2)*v/max) - 1
		pts = append(pts, fmt.Sprintf("%d,%d", x, y))
	}
	return template.HTML(fmt.Sprintf(
		`<svg width="%d" height="%d" viewBox="0 0 %d %d" preserveAspectRatio="none">`+
			`<polyline fill="none" stroke="%s" stroke-width="1.2" points="%s"/></svg>`,
		w, h, w, h, stroke, strings.Join(pts, " "),
	))
}

// SparklineSVG returns an inline SVG polyline for the given buckets.
// `stroke` is a CSS colour or `currentColor`.
//
//nolint:gosec // G203: only numbers and caller-supplied constant colours reach the markup
func SparklineSVG(b [bucketCount]uint32, w, h int, stroke string) template.HTML {
	if stroke == "" {
		stroke = "currentColor"
	}
	var max uint32 = 1
	for _, v := range b {
		if v > max {
			max = v
		}
	}
	pts := make([]string, 0, bucketCount)
	for i, v := range b {
		x := i * w / (bucketCount - 1)
		y := h - int(uint32(h-2)*v/max) - 1
		pts = append(pts, fmt.Sprintf("%d,%d", x, y))
	}
	return template.HTML(fmt.Sprintf(
		`<svg width="%d" height="%d" viewBox="0 0 %d %d" preserveAspectRatio="none">`+
			`<polyline fill="none" stroke="%s" stroke-width="1.2" points="%s"/></svg>`,
		w, h, w, h, stroke, strings.Join(pts, " "),
	))
}
