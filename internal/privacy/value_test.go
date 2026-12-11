// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestShieldMapReplacesSensitiveKeysWhole(t *testing.T) {
	in := map[string]any{
		"password":      map[string]any{"nested": "x"},
		"session_count": float64(3),
		"qty":           float64(3),
		"note":          "Bearer abcDEF123456789xyz",
		"items":         []any{map[string]any{"api_key": "k1"}, "plain"},
		"message":       "login failed password=hunter2",
	}
	want := map[string]any{
		"password":      Filtered,
		"session_count": Filtered,
		"qty":           float64(3),
		"note":          "Bearer " + Filtered,
		"items":         []any{map[string]any{"api_key": Filtered}, "plain"},
		"message":       "login failed password=hunter2",
	}
	got := ShieldMap(in)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	if in["password"].(map[string]any)["nested"] != "x" {
		t.Fatal("ShieldMap mutated its input")
	}
	if ShieldMap(nil) != nil {
		t.Fatal("ShieldMap(nil) must stay nil")
	}
}

func TestShieldMapKeepsBooleansAndNil(t *testing.T) {
	in := map[string]any{"token_valid": true, "password": nil, "session": "None", "api_key": "k1"}
	want := map[string]any{"token_valid": true, "password": nil, "session": "None", "api_key": Filtered}
	if got := ShieldMap(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
}

// TestShieldMapKeepsNullWordStrings pins ShieldMap to the same null-word
// exception ShieldStringMap already has: a sensitive key whose value is the
// string true/false/null/nil/none, in any case, holds no credential.
func TestShieldMapKeepsNullWordStrings(t *testing.T) {
	in := map[string]any{"token": "None", "is_auth": "True"}
	if got := ShieldMap(in); !reflect.DeepEqual(got, in) {
		t.Fatalf("got %#v\nwant unchanged %#v", got, in)
	}
}

func TestShieldStringMap(t *testing.T) {
	got := ShieldStringMap(map[string]string{
		"Authorization": "Bearer x", "Cookie": "a=b", "X-Api-Key": "k1", "X-Auth-Token": "t1",
		"Content-Type": "application/json", "X-Request-Id": "req-1", "Referer": "https://u:p@h/",
		"X-Csrf-Token-Required": "false", "Token-Valid": "TRUE",
	})
	want := map[string]string{
		"Authorization": Filtered, "Cookie": Filtered, "X-Api-Key": Filtered, "X-Auth-Token": Filtered,
		"Content-Type": "application/json", "X-Request-Id": "req-1", "Referer": "https://" + Filtered + "@h/",
		"X-Csrf-Token-Required": "false", "Token-Valid": "TRUE",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	if ShieldStringMap(nil) != nil {
		t.Fatal("ShieldStringMap(nil) must stay nil")
	}
}

func TestShieldValue(t *testing.T) {
	if got := ShieldValue([]string{"Bearer abcDEF123456789xyz", "ok"}); !reflect.DeepEqual(got, []string{"Bearer " + Filtered, "ok"}) {
		t.Fatalf("[]string: got %#v", got)
	}
	if ShieldValue([]any(nil)) != nil || ShieldValue([]string(nil)) != nil {
		t.Fatal("nil slices must stay nil")
	}
	for _, v := range []any{float64(4111111111111111), json.Number("4242" + "424242424242"), true, nil} {
		if got := ShieldValue(v); got != v {
			t.Errorf("ShieldValue(%#v) = %#v, want it unchanged", v, got)
		}
	}
}

func TestShieldRaw(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"clean json keeps exact bytes", `{"b":1, "a":2.50,"msg":"<ok>"}`, `{"b":1, "a":2.50,"msg":"<ok>"}`},
		{"clean text keeps bytes", "GET /health 200", "GET /health 200"},
		{"json with sensitive key", `{"msg":"login","password":"hunter2","n":12345678901234567890}`, `{"msg":"login","n":12345678901234567890,"password":"[Filtered]"}`},
		{"json array", `[{"token":"t"},"<x>"]`, `[{"token":"[Filtered]"},"<x>"]`},
		{"json string value with a pattern", `{"url":"/reset?token=abc` + `123"}`, `{"url":"/reset?token=[Filtered]"}`},
		{"text with a pattern", "GET /reset?token=abc" + "123 ok", "GET /reset?token=[Filtered] ok"},
		{"KEPT: pair in plain text", "login password=hunter2 ok", "login password=hunter2 ok"},
		{"KEPT: broken json is plain text", `{"password":"hunter2"`, `{"password":"hunter2"`},
		{"bare card number line", "4111" + "111111111111", "[Filtered]"},
		{"json number keeps exact bytes", `{"n":4111` + `111111111111}`, `{"n":4111` + `111111111111}`},
		{"padded clean json keeps bytes", "  " + `{"a":1}` + "\n", "  " + `{"a":1}` + "\n"},
		{"boolean under a token key keeps exact bytes", `{"token_valid":true}`, `{"token_valid":true}`},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(ShieldRaw([]byte(tc.in)))
			if got != tc.want {
				t.Fatalf("ShieldRaw(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if again := string(ShieldRaw([]byte(got))); again != got {
				t.Fatalf("not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func FuzzShieldRaw(f *testing.F) {
	for _, s := range []string{`{"password":"x"}`, `[1,"?token=a"]`, "plain", `{"a":{"api_key":[1,2]}}`, `{"n":1e400}`, `{"token_valid":true,"u":"https://u:p@h"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		once := ShieldRaw(raw)
		if twice := ShieldRaw(once); string(twice) != string(once) {
			t.Fatalf("not idempotent:\n in %q\nonce %q\ntwice %q", raw, once, twice)
		}
		trimmed := bytes.TrimSpace(raw)
		if json.Valid(raw) && len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && !json.Valid(once) {
			t.Fatalf("valid JSON object/array became invalid: %q -> %q", raw, once)
		}
	})
}
