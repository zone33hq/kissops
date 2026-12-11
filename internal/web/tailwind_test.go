// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package web

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// knownCustom lists classes that are not Tailwind utilities: they are defined
// in a <style> block or targeted by JS/CSS selectors only. Add here, with a
// reason, when the test reports one of them.
var knownCustom = map[string]string{
	"dropdown":         "base.html <style>: closes <details> chevrons",
	"debugbar-badge":   "base.html <style>: fixed-position badge",
	"bulk-toolbar":     "alerts_list.html <style>: :has() toolbar",
	"alerts-table":     "alerts_list.html <style>: :has() selector anchor",
	"plan":             "debug_request_detail.html: unstyled hx-target=\"next .plan\" anchor for explain output",
	"mobile-menu":      "base.html: e2e selector for the phone menu",
	"public-dsn-field": "project_detail.html: e2e selector for each public DSN input",
	"kind-tab":         "monitors_list.html: hook class for the kind-switcher buttons, unstyled",
}

var (
	actionRe     = regexp.MustCompile(`\{\{[^{}]*\}\}`)
	classAttrRe  = regexp.MustCompile(`class=(?:"([^"]*)"|'([^']*)')`)
	styleBlockRe = regexp.MustCompile(`(?s)<style[^>]*>(.*?)</style>`)
	styleClassRe = regexp.MustCompile(`\.([a-zA-Z][\w-]*)`)
	// A Tailwind class token: lower-case letters/digits plus the punctuation
	// utilities use (variants, fractions, arbitrary values). Must contain a letter.
	tokenRe = regexp.MustCompile(`^[a-z0-9:\-\[\]/\.%#!]+$`)
)

// cssEscape mirrors how Tailwind writes a class as a selector in its output:
// every non-identifier character is backslash-escaped.
func cssEscape(class string) string {
	var b strings.Builder
	for _, r := range class {
		switch r {
		case '[', ']', ':', '/', '.', '%', '#', '!', '(', ')', ',', '&', '+', '*', '>', '~', '@':
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// selectorPresent reports whether escaped (an already cssEscape'd class) is
// compiled in css as a genuine selector, not merely as a prefix of a longer
// one. It requires a selector terminator right after the match, e.g. "{"
// (".foo{"), ":" (a pseudo-class or an escaped variant colon), "," (a
// selector list), or whitespace — so "text-red" does not falsely match
// ".text-red-400{...}".
func selectorPresent(css, escaped string) bool {
	pattern := `\.` + regexp.QuoteMeta(escaped) + `[{:,.>~+\[)\s]`
	return regexp.MustCompile(pattern).MatchString(css)
}

// extractClassTokens pulls the space-separated tokens out of every
// class="…"/class='…' attribute (or Go string literal that looks like one)
// in src. When stripActions is true, Go template actions ({{ ... }}) are
// blanked first so a conditional expression inside a class attribute isn't
// split into bogus tokens.
func extractClassTokens(src string, stripActions bool) []string {
	if stripActions {
		src = actionRe.ReplaceAllString(src, " ")
	}
	var toks []string
	for _, m := range classAttrRe.FindAllStringSubmatch(src, -1) {
		attr := m[1]
		if attr == "" {
			attr = m[2]
		}
		toks = append(toks, strings.Fields(attr)...)
	}
	return toks
}

func TestTemplatesUseOnlyCompiledClasses(t *testing.T) {
	css, err := os.ReadFile(filepath.Join("static", "tailwind.css"))
	if err != nil {
		t.Fatalf("read compiled css: %v", err)
	}
	cssText := string(css)

	files, err := filepath.Glob(filepath.Join("templates", "*.html"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob templates: %v (%d files)", err, len(files))
	}

	custom := map[string]bool{}
	for k := range knownCustom {
		custom[k] = true
	}
	missing := map[string][]string{} // class -> files

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		src := string(raw)
		for _, m := range styleBlockRe.FindAllStringSubmatch(src, -1) {
			for _, c := range styleClassRe.FindAllStringSubmatch(m[1], -1) {
				custom[c[1]] = true
			}
		}
		for _, tok := range extractClassTokens(src, true) {
			if !tokenRe.MatchString(tok) || !strings.ContainsAny(tok, "abcdefghijklmnopqrstuvwxyz") {
				continue
			}
			if custom[tok] {
				continue
			}
			if selectorPresent(cssText, cssEscape(tok)) {
				continue
			}
			missing[tok] = append(missing[tok], filepath.Base(f))
		}
	}

	// Handlers emit a few class strings from Go (toasts, badges) — the same
	// ones tailwind.config.js scans into the build. Skip _test.go (fixtures,
	// not shipped markup) and any token containing "%" (a fmt verb; Go
	// assembles the real class at runtime, so it's neither compiled nor
	// guarded — see the comment in tailwind.config.js).
	handlerFiles, err := filepath.Glob(filepath.Join("handlers", "*.go"))
	if err != nil || len(handlerFiles) == 0 {
		t.Fatalf("glob handlers: %v (%d files)", err, len(handlerFiles))
	}
	for _, f := range handlerFiles {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, tok := range extractClassTokens(string(raw), false) {
			if strings.Contains(tok, "%") {
				continue
			}
			if !tokenRe.MatchString(tok) || !strings.ContainsAny(tok, "abcdefghijklmnopqrstuvwxyz") {
				continue
			}
			if custom[tok] {
				continue
			}
			if selectorPresent(cssText, cssEscape(tok)) {
				continue
			}
			missing[tok] = append(missing[tok], filepath.Base(f))
		}
	}

	// The package directory itself emits a class string too (icons.go), and
	// tailwind.config.js already scans "./internal/web/*.go" alongside
	// handlers/*.go for exactly this reason.
	pkgFiles, err := filepath.Glob("*.go")
	if err != nil || len(pkgFiles) == 0 {
		t.Fatalf("glob package dir: %v (%d files)", err, len(pkgFiles))
	}
	for _, f := range pkgFiles {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, tok := range extractClassTokens(string(raw), false) {
			if strings.Contains(tok, "%") {
				continue
			}
			if !tokenRe.MatchString(tok) || !strings.ContainsAny(tok, "abcdefghijklmnopqrstuvwxyz") {
				continue
			}
			if custom[tok] {
				continue
			}
			if selectorPresent(cssText, cssEscape(tok)) {
				continue
			}
			missing[tok] = append(missing[tok], filepath.Base(f))
		}
	}

	if len(missing) == 0 {
		return
	}
	names := make([]string, 0, len(missing))
	for c := range missing {
		names = append(names, c)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, c := range names {
		b.WriteString("  " + c + "  (" + strings.Join(uniq(missing[c]), ", ") + ")\n")
	}
	t.Fatalf("%d classes used in templates are missing from static/tailwind.css.\n"+
		"Run `make tailwind` and commit internal/web/static/tailwind.css.\n"+
		"If a class is intentionally custom, add it to knownCustom in this test.\n%s", len(names), b.String())
}

func TestSelectorPresentRejectsPrefixMatches(t *testing.T) {
	css := `.text-red-400{color:red}.md\:grid-cols-2{display:grid}.hover\:bg-x:hover{background:x}`
	cases := []struct {
		class string
		want  bool
	}{
		{"text-red", false},
		{"text-red-400", true},
		{"md:grid-cols-2", true},
		{"hover:bg-x", true},
	}
	for _, c := range cases {
		if got := selectorPresent(css, cssEscape(c.class)); got != c.want {
			t.Errorf("selectorPresent(%q) = %v, want %v", c.class, got, c.want)
		}
	}
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
