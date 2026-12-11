// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"regexp"
	"strings"
)

// Browser detection. Order matters: Edge and Opera both carry a Chrome/
// token (they are Chromium-based), so they must be checked first; Safari is
// recognized by Version/ + Safari/ together, since Chrome's UA also carries
// a bare "Safari/" compatibility token with no "Version/".
var (
	edgeRe    = regexp.MustCompile(`Edg/([\d.]+)`)
	operaRe   = regexp.MustCompile(`OPR/([\d.]+)`)
	chromeRe  = regexp.MustCompile(`Chrome/([\d.]+)`)
	firefoxRe = regexp.MustCompile(`Firefox/([\d.]+)`)
	safariVer = regexp.MustCompile(`Version/([\d.]+)`)
	safariTag = regexp.MustCompile(`Safari/`)
)

// OS detection. Android's UA also carries "Linux", and iOS's carries "like
// Mac OS X", so both must be checked before their broader relatives.
var (
	windowsRe = regexp.MustCompile(`Windows NT`)
	androidRe = regexp.MustCompile(`Android ([\d.]+)`)
	iphoneRe  = regexp.MustCompile(`iPhone OS ([\d_]+)`)
	ipadRe    = regexp.MustCompile(`iPad; CPU OS ([\d_]+)`)
	macRe     = regexp.MustCompile(`Mac OS X ([\d_]+)`)
	crosRe    = regexp.MustCompile(`CrOS`)
	linuxRe   = regexp.MustCompile(`Linux`)
)

// parseUserAgent extracts a coarse "Name version" browser and OS label from
// an HTTP User-Agent header. It is a small heuristic, not a full UA parser:
// good enough for the tags a responder glances at ("which browser? which
// OS?"), not for anything that needs to be exhaustive. Either or both return
// values are "" when the UA does not match anything recognized (a backend
// SDK, curl, an unfamiliar browser).
func parseUserAgent(ua string) (browser, os string) {
	return parseBrowser(ua), parseOS(ua)
}

func parseBrowser(ua string) string {
	if m := edgeRe.FindStringSubmatch(ua); m != nil {
		return "Edge " + trimVersion(m[1])
	}
	if m := operaRe.FindStringSubmatch(ua); m != nil {
		return "Opera " + trimVersion(m[1])
	}
	if m := chromeRe.FindStringSubmatch(ua); m != nil {
		return "Chrome " + trimVersion(m[1])
	}
	if m := firefoxRe.FindStringSubmatch(ua); m != nil {
		return "Firefox " + trimVersion(m[1])
	}
	if m := safariVer.FindStringSubmatch(ua); m != nil && safariTag.MatchString(ua) {
		return "Safari " + trimVersion(m[1])
	}
	return ""
}

func parseOS(ua string) string {
	if windowsRe.MatchString(ua) {
		return "Windows"
	}
	if m := androidRe.FindStringSubmatch(ua); m != nil {
		return "Android " + trimVersion(m[1])
	}
	if m := iphoneRe.FindStringSubmatch(ua); m != nil {
		return "iOS " + trimVersion(strings.ReplaceAll(m[1], "_", "."))
	}
	if m := ipadRe.FindStringSubmatch(ua); m != nil {
		return "iOS " + trimVersion(strings.ReplaceAll(m[1], "_", "."))
	}
	if m := macRe.FindStringSubmatch(ua); m != nil {
		return "macOS " + trimVersion(strings.ReplaceAll(m[1], "_", "."))
	}
	if crosRe.MatchString(ua) {
		return "ChromeOS"
	}
	if linuxRe.MatchString(ua) {
		return "Linux"
	}
	return ""
}

// trimVersion caps a dotted version string at major.minor.patch: Chrome's
// UA carries a fourth build component ("128.0.0.0") nobody needs in a tag.
func trimVersion(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) > 3 {
		parts = parts[:3]
	}
	return strings.Join(parts, ".")
}
