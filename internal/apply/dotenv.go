// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// DotenvLookup reads a .env file, docker-compose style, into a variable
// lookup. A missing file is not an error: its lookup finds nothing.
//
// Lines are KEY=VALUE, optionally prefixed with `export `. Blank lines, lines
// starting with # and lines without "=" are skipped — the file is often the
// application's own .env and may hold syntax this reader has no use for. A
// value in matching single or double quotes is unquoted (double quotes
// understand \n, \" and \\) and may be followed by a # comment; an unquoted
// value ends at " #". The last occurrence of a key wins.
func DotenvLookup(path string) (func(string) (string, bool), error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return func(string) (string, bool) { return "", false }, nil
	}
	if err != nil {
		return nil, err
	}

	vars := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if key, value, _, ok := dotenvAssignment(line); ok {
			vars[key] = dotenvValue(value)
		}
	}
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}, nil
}

// dotenvAssignment splits a KEY=VALUE line, optionally prefixed with
// `export `, into its key and the text after "="; ok is false for a blank
// line, a comment, or a line without "=" or a key. UpsertDotenv finds the
// lines to replace with it, so both agree on what assigns a key.
func dotenvAssignment(line string) (key, value string, export, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false, false
	}
	line, export = strings.CutPrefix(line, "export ")
	key, value, ok = strings.Cut(line, "=")
	if key = strings.TrimSpace(key); !ok || key == "" {
		return "", "", false, false
	}
	return key, value, export, true
}

// dotenvValue unquotes, or trims and strips the comment from, the text after "=".
func dotenvValue(s string) string {
	if t := strings.TrimSpace(s); len(t) >= 2 && (t[0] == '"' || t[0] == '\'') {
		if end := closingQuote(t); end > 0 {
			if rest := strings.TrimSpace(t[end+1:]); rest == "" || rest[0] == '#' {
				if t[0] == '\'' {
					return t[1:end]
				}
				return unescapeDoubleQuoted(t[1:end])
			}
		}
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// closingQuote returns the index of the quote that closes t[0], or -1. Inside
// double quotes a backslash escapes the next character.
func closingQuote(t string) int {
	for i := 1; i < len(t); i++ {
		switch {
		case t[0] == '"' && t[i] == '\\':
			i++
		case t[i] == t[0]:
			return i
		}
	}
	return -1
}

func unescapeDoubleQuoted(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case '"', '\\':
				b.WriteByte(s[i+1])
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ChainLookup asks each lookup in turn and returns the first hit, so earlier
// sources win even with an empty value. The CLI chains the shell environment
// before the .env file.
func ChainLookup(lookups ...func(string) (string, bool)) func(string) (string, bool) {
	return func(name string) (string, bool) {
		for _, lookup := range lookups {
			if v, ok := lookup(name); ok {
				return v, true
			}
		}
		return "", false
	}
}
