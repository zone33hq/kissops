// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
)

// ShieldValue returns v with credentials removed. Maps and slices are copied,
// never mutated, so the caller's decoded payload stays intact. Strings go
// through ShieldString; numbers, booleans and nil pass through.
func ShieldValue(v any) any {
	switch x := v.(type) {
	case string:
		return ShieldString(x)
	case map[string]any:
		return ShieldMap(x)
	case map[string]string:
		return ShieldStringMap(x)
	case []any:
		if x == nil {
			return nil
		}
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = ShieldValue(e)
		}
		return out
	case []string:
		if x == nil {
			return nil
		}
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = ShieldString(e)
		}
		return out
	default:
		return v
	}
}

// ShieldMap returns a copy of m in which the value of every sensitive key
// (IsSensitiveKey) is Filtered, whatever its type, and every other value is
// shielded recursively. A boolean or nil under a sensitive key is kept, and
// so is a string holding the word true, false, null, nil or none, in any
// case (isNullWord), the same as ShieldStringMap: {"token_valid": true} and
// {"token": "None"} hold no credential.
func ShieldMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) {
			switch x := v.(type) {
			case nil, bool:
				out[k] = v
			case string:
				if isNullWord(x) {
					out[k] = v
				} else {
					out[k] = Filtered
				}
			default:
				out[k] = Filtered
			}
			continue
		}
		out[k] = ShieldValue(v)
	}
	return out
}

// ShieldStringMap is ShieldMap for string maps: headers and tags. Under a
// sensitive key the words true, false, null, nil and none, in any case, are
// kept.
func ShieldStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) && !isNullWord(v) {
			out[k] = Filtered
			continue
		}
		out[k] = ShieldString(v)
	}
	return out
}

// isNullWord reports whether v is a boolean or null word.
func isNullWord(v string) bool {
	switch strings.ToLower(v) {
	case "true", "false", "null", "nil", "none":
		return true
	}
	return false
}

// ShieldRaw shields one log line. A line that is a whole JSON object or array
// is walked structurally, so its keys go through IsSensitiveKey; it is
// re-encoded (keys sorted, numbers kept verbatim, HTML not escaped) only when
// something was filtered, so clean lines keep their exact bytes. Anything
// else is shielded as text.
func ShieldRaw(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed) {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err == nil {
			shielded := ShieldValue(v)
			if reflect.DeepEqual(v, shielded) {
				return raw
			}
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(shielded); err == nil {
				return bytes.TrimRight(buf.Bytes(), "\n")
			}
		}
	}
	s := string(raw)
	if out := ShieldString(s); out != s {
		return []byte(out)
	}
	return raw
}
