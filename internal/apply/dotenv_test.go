// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"os"
	"path/filepath"
	"testing"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDotenv_Parsing(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	env := "# a comment\n" +
		"   \n" +
		"PLAIN=value\n" +
		"export EXPORTED=yes\n" +
		"  SPACED = spaced value  \n" +
		`DQ="line1\nline2 \"quoted\" back\\slash"` + "\n" +
		`SQ='single $X \n raw'` + "\n" +
		`DQ_COMMENT="hash # inside" # trailing comment` + "\n" +
		"UNQUOTED_COMMENT=abc #comment\n" +
		"HASH_NO_SPACE=abc#def\n" +
		"URL=https://hooks.example.com/services/T0/B0?a=1#frag\n" +
		"EMPTY=\n" +
		"EMPTY_COMMENT= # nothing\n" +
		"EQUALS=a=b=c\n" +
		`MISMATCH="abc'` + "\n" +
		"NO_EQUALS_SIGN\n" +
		"CRLF=windows\r\n" +
		"DUP=first\n" +
		"DUP=second\n"
	if err := os.WriteFile(path, []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}

	lookup, err := DotenvLookup(path)
	if err != nil {
		t.Fatalf("DotenvLookup: %v", err)
	}
	for key, want := range map[string]string{
		"PLAIN":            "value",
		"EXPORTED":         "yes",
		"SPACED":           "spaced value",
		"DQ":               "line1\nline2 \"quoted\" back\\slash",
		"SQ":               `single $X \n raw`,
		"DQ_COMMENT":       "hash # inside",
		"UNQUOTED_COMMENT": "abc",
		"HASH_NO_SPACE":    "abc#def",
		"URL":              "https://hooks.example.com/services/T0/B0?a=1#frag",
		"EMPTY":            "",
		"EMPTY_COMMENT":    "",
		"EQUALS":           "a=b=c",
		"MISMATCH":         `"abc'`,
		"CRLF":             "windows",
		"DUP":              "second",
	} {
		got, ok := lookup(key)
		if !ok || got != want {
			t.Errorf("%s = %q, %v; want %q, true", key, got, ok, want)
		}
	}
	for _, key := range []string{"NO_EQUALS_SIGN", "export EXPORTED", "ABSENT", "# a comment"} {
		if got, ok := lookup(key); ok {
			t.Errorf("%s = %q, want not found", key, got)
		}
	}
}

func TestDotenv_MissingFileIsEmptyOtherErrorsAreNot(t *testing.T) {
	lookup, err := DotenvLookup(filepath.Join(t.TempDir(), "absent.env"))
	if err != nil {
		t.Fatalf("missing file: err = %v, want nil", err)
	}
	if v, ok := lookup("ANY"); ok {
		t.Errorf("empty lookup returned %q", v)
	}

	if _, err := DotenvLookup(t.TempDir()); err == nil {
		t.Error("reading a directory: err = nil, want the read error")
	}
}

func TestChainLookup_ShellWinsOverDotenv(t *testing.T) {
	shell := mapLookup(map[string]string{"A": "shell", "SET_EMPTY": ""})
	dotenv := mapLookup(map[string]string{"A": "dotenv", "B": "dotenv-b", "SET_EMPTY": "dotenv"})
	lookup := ChainLookup(shell, dotenv)

	for key, want := range map[string]string{"A": "shell", "B": "dotenv-b", "SET_EMPTY": ""} {
		if got, ok := lookup(key); !ok || got != want {
			t.Errorf("%s = %q, %v; want %q, true", key, got, ok, want)
		}
	}
	if _, ok := lookup("C"); ok {
		t.Error("C found, want not found in either source")
	}
	if _, ok := ChainLookup()("A"); ok {
		t.Error("an empty chain found a value")
	}
}
