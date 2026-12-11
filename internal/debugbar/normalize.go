// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"regexp"
	"strings"
)

// inList matches a placeholder list built at runtime — `IN (?, ?, ?)` — so
// that the same query, issued once with three ids and again with seven,
// normalizes to the same key and groups together.
//
// Every store in this codebase uses `?` placeholders, so two executions of the
// same prepared statement already produce byte-identical SQL text. A
// dynamically sized IN list is the one construct that breaks that, which is why
// it is the only value-level rewrite here.
var inList = regexp.MustCompile(`(?i)\bIN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)`)

// Normalize reduces a statement to a grouping key: whitespace collapsed,
// trailing semicolon dropped, runtime IN lists folded to a single token.
func Normalize(sql string) string {
	s := strings.Join(strings.Fields(sql), " ")
	s = strings.TrimSuffix(s, ";")
	s = strings.TrimSpace(s)
	return inList.ReplaceAllString(s, "IN (…)")
}
