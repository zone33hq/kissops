// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"bytes"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/zone33hq/kissops/internal/domain"
)

// Normalize returns the canonical byte sequence for an ErrorEvent. The hash
// of these bytes is the GroupKey. This function is the SOLE definition of
// the grouping rule — no per-project config, no runtime knobs.
//
// Rules (the "Sentry Trap" guard):
//   - ExcType lowercased.
//   - Variable tokens stripped from Message and frame ContextLine:
//     UUIDs, 0x-hex addresses, integers of length >= 4,
//     quoted string literals (both single and double quoted).
//   - Frame Filename normalized to relative-against-project (AbsPath fallback:
//     last 3 path segments).
//   - Lineno excluded from output.
//   - Stack order preserved.
//   - Browser frames (URL filename or abs_path) contribute the bundle path
//     only, hashes collapsed; no function, module or context line.
var (
	reUUID    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reHexAddr = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	reLongInt = regexp.MustCompile(`\b\d{4,}\b`)
	reDQuote  = regexp.MustCompile(`"[^"]*"`)
	reSQuote  = regexp.MustCompile(`'[^']*'`)
)

func stripTokens(s string) string {
	s = reUUID.ReplaceAllString(s, "<uuid>")
	s = reHexAddr.ReplaceAllString(s, "<hex>")
	s = reLongInt.ReplaceAllString(s, "<int>")
	s = reDQuote.ReplaceAllString(s, `"<str>"`)
	s = reSQuote.ReplaceAllString(s, `'<str>'`)
	return s
}

// normalizeFilename keeps relative paths as-is; absolute paths collapse to the
// last 3 segments so deploy-path drift doesn't fragment groups.
func normalizeFilename(filename, absPath string) string {
	if filename != "" && !path.IsAbs(filename) {
		return filename
	}
	candidate := filename
	if candidate == "" {
		candidate = absPath
	}
	if !path.IsAbs(candidate) {
		return candidate
	}
	parts := strings.Split(strings.TrimPrefix(candidate, "/"), "/")
	if len(parts) > 3 {
		parts = parts[len(parts)-3:]
	}
	return strings.Join(parts, "/")
}

// isBrowserFrame reports whether a frame came from a browser bundle: its
// filename or abs_path is an http(s) URL. Browser SDKs send the page's asset
// URL there; backend SDKs send a filesystem path or a module path.
func isBrowserFrame(f domain.StackFrame) bool {
	return hasURLScheme(f.Filename) || hasURLScheme(f.AbsPath)
}

func hasURLScheme(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// bundlePath is the group-key form of a browser frame: the URL path with no
// scheme, host or query, leading slash trimmed, and every content hash in
// the basename collapsed to <h>. A bundler stamps a new hash on every build
// (index-3f2a1c.js, index-BXk3s_lQ.js, main.4f3a2b1c.chunk.js); without
// this every deploy would open a new group for the same error.
//
// A hash is a "." or "-" separated part of the basename that is 6 to 32
// characters of [A-Za-z0-9_] holding at least one digit and one letter. The
// rule is a heuristic and deliberately has no knob; it can collapse a
// legitimate part like "react18", which costs nothing but a little
// specificity (token-model spec, D4).
func bundlePath(f domain.StackFrame) string {
	raw := f.Filename
	if !hasURLScheme(raw) {
		raw = f.AbsPath
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	p := strings.TrimPrefix(u.Path, "/")
	if p == "" {
		return ""
	}
	dir, base := path.Split(p)
	return dir + collapseHashes(base)
}

// collapseHashes rewrites hash-like parts of a basename to <h>, keeping the
// separators as they were.
func collapseHashes(base string) string {
	var out strings.Builder
	start := 0
	flush := func(end int) {
		part := base[start:end]
		if looksLikeHash(part) {
			out.WriteString("<h>")
		} else {
			out.WriteString(part)
		}
	}
	for i, r := range base {
		if r == '.' || r == '-' {
			flush(i)
			out.WriteRune(r)
			start = i + 1
		}
	}
	flush(len(base))
	return out.String()
}

func looksLikeHash(part string) bool {
	if len(part) < 6 || len(part) > 32 {
		return false
	}
	var digit, letter bool
	for _, r := range part {
		switch {
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsLetter(r):
			letter = true
		case r == '_':
		default:
			return false
		}
	}
	return digit && letter
}

func Normalize(e *domain.ErrorEvent) []byte {
	var buf bytes.Buffer
	buf.WriteString("exc=")
	buf.WriteString(strings.ToLower(e.ExcType))
	buf.WriteByte('\n')

	buf.WriteString("msg=")
	if e.MessageTemplate != "" {
		// A log event's format string already has placeholders where the
		// ids were (Sentry logentry.message); it is the stable key.
		buf.WriteString(stripTokens(e.MessageTemplate))
	} else {
		buf.WriteString(stripTokens(e.Message))
	}
	buf.WriteByte('\n')

	for i, f := range e.StackTrace {
		buf.WriteString("f[")
		buf.WriteString(itoa(i))
		buf.WriteString("]=")
		if isBrowserFrame(f) {
			// Minifiers rename functions and rewrite lines every build; the
			// bundle path is the only stable coordinate (token-model spec, D4).
			buf.WriteString(bundlePath(f))
			buf.WriteByte('\n')
			continue
		}
		buf.WriteString(f.Module)
		buf.WriteByte('|')
		buf.WriteString(normalizeFilename(f.Filename, f.AbsPath))
		buf.WriteByte('|')
		buf.WriteString(f.Function)
		buf.WriteByte('|')
		buf.WriteString(stripTokens(f.ContextLine))
		buf.WriteByte('\n')
	}

	return buf.Bytes()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	neg := i < 0
	if neg {
		i = -i
	}
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}

// reInt matches any run of digits, with no word boundaries: "5000ms" has no
// boundary between the digits and the unit, and a title has to collapse it.
var reInt = regexp.MustCompile(`\d+`)

// TitleText normalizes a message for display as a group title.
//
// The rule is not "strip more" or "strip less" than the group key — it is
// "collapse exactly what grouping collapsed, and no more":
//
//   - INSIDE a quoted span, grouping replaced the whole thing with <str>, so
//     every id in there is already invisible to the group key. The title
//     collapses uuids, hex and ALL integers there, which keeps the sentence
//     while staying identical for every event in the group.
//   - OUTSIDE quotes, grouping only collapsed uuids, hex and integers of four
//     digits or more. The title must not go further, or two genuinely distinct
//     groups (say product p-005 and p-007) would render the same label.
//
// Get this wrong in either direction and the list lies: too gentle and the
// title flickers between events of one group, too aggressive and separate
// groups look like duplicates.
//
//	KeyError: 'order 41e4ff44-… missing in shard 1'   raw — unreadable in a list
//	KeyError: 'order <uuid> missing in shard <n>'     what a reader wants
//
// Two normalizers is a deliberate cost. The alternative is showing the raw
// first-seen message, which is what made the list unreadable; the alternative
// to THAT is configurable fingerprint rules, i.e. the Sentry Trap.
func TitleText(s string) string {
	insideQuotes := func(span string) string {
		span = reUUID.ReplaceAllString(span, "<uuid>")
		span = reHexAddr.ReplaceAllString(span, "<hex>")
		return reInt.ReplaceAllString(span, "<n>")
	}
	s = reDQuote.ReplaceAllStringFunc(s, insideQuotes)
	s = reSQuote.ReplaceAllStringFunc(s, insideQuotes)
	s = reUUID.ReplaceAllString(s, "<uuid>")
	s = reHexAddr.ReplaceAllString(s, "<hex>")
	s = reLongInt.ReplaceAllString(s, "<int>")
	return s
}

// Culprit names where an error came from: the topmost in-app frame, rendered
// as "file in function". It is what disambiguates two groups that share a
// normalized title but were raised from different code paths — the case a
// reader sees as a duplicate.
//
// Falls back to the last frame when no frame is marked in_app, because a
// stack of only library frames still has a most-specific location.
//
// A browser frame (one whose filename or abs_path is a URL) is rendered as
// the bundle path alone, with no function: minifiers rename functions on
// every build, so including one would open a new group on each redeploy.
//
// A message-only event (logger.error without an exception) has no frames;
// its logger name is the most specific location it carries.
func Culprit(e *domain.ErrorEvent) string {
	if len(e.StackTrace) == 0 {
		return e.Logger
	}
	pick := -1
	for i := len(e.StackTrace) - 1; i >= 0; i-- {
		if e.StackTrace[i].InApp {
			pick = i
			break
		}
	}
	if pick < 0 {
		pick = len(e.StackTrace) - 1
	}
	f := e.StackTrace[pick]
	if isBrowserFrame(f) {
		return bundlePath(f)
	}
	file := normalizeFilename(f.Filename, f.AbsPath)
	switch {
	case file != "" && f.Function != "":
		return file + " in " + f.Function
	case file != "":
		return file
	default:
		return f.Function
	}
}
