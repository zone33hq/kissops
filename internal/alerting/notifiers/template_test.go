// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"bytes"
	"strings"
	"testing"
	"text/template"
)

// TestFuncMap_URLQueryEscape covers Unicode + ampersand + space — the three
// killers in GET-URL embedding.
func TestFuncMap_URLQueryEscape(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"hello world", "hello+world"},
		{"DB Down & Broken", "DB+Down+%26+Broken"},
		{"héllo", "h%C3%A9llo"},
		{"", ""},
	}
	for _, c := range cases {
		got := renderInline(t, `{{. | urlquery}}`, c.in)
		if got != c.want {
			t.Errorf("urlquery(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestFuncMap_JSONEscapesQuotes verifies the json pipe yields a valid JSON
// scalar even when the input contains characters that would otherwise break
// a hand-rolled JSON body.
func TestFuncMap_JSONEscapesQuotes(t *testing.T) {
	got := renderInline(t, `{{. | json}}`, `He said "hi"`+"\nnewline")
	if got != `"He said \"hi\"\nnewline"` {
		t.Errorf("json(%q) = %q", `He said "hi"`+"\nnewline", got)
	}
}

func TestFuncMap_HTMLEscape(t *testing.T) {
	got := renderInline(t, `{{. | htmlescape}}`, `<b>x&y</b>`)
	if got != `&lt;b&gt;x&amp;y&lt;/b&gt;` {
		t.Errorf("htmlescape = %q", got)
	}
}

func renderInline(t *testing.T, src string, data any) string {
	t.Helper()
	tt, err := template.New("t").Funcs(FuncMap).Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var buf bytes.Buffer
	if err := tt.Execute(&buf, data); err != nil {
		t.Fatalf("execute: %v", err)
	}
	return buf.String()
}

// TestRenderText_PropagatesParseError ensures broken template syntax doesn't
// silently return blank — the caller (webhook notifier) needs the error to
// surface to the operator.
func TestRenderText_PropagatesParseError(t *testing.T) {
	_, err := renderText("test", `{{ .Alert.Title `, struct{}{})
	if err == nil || !strings.Contains(err.Error(), "unclosed") {
		t.Fatalf("expected unclosed-action error, got %v", err)
	}
}
