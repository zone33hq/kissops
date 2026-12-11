// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfreport

import (
	"strings"
	"testing"
)

func TestParseDSN(t *testing.T) {
	for _, tc := range []struct{ dsn, endpoint, key string }{
		{"https://abc123@kissops.example/3", "https://kissops.example/api/3/envelope/", "abc123"},
		{"http://tok@kissops.example.com:8080/7", "http://kissops.example.com:8080/api/7/envelope/", "tok"},
		{"https://tok@host/prefix/42", "https://host/prefix/api/42/envelope/", "tok"},
	} {
		ep, key, err := ParseDSN(tc.dsn)
		if err != nil || ep != tc.endpoint || key != tc.key {
			t.Errorf("ParseDSN(%q) = %q, %q, %v; want %q, %q", tc.dsn, ep, key, err, tc.endpoint, tc.key)
		}
	}
	for _, bad := range []string{"", "not a url", "https://host/3", "https://tok@host/", "tok@host/3"} {
		_, _, err := ParseDSN(bad)
		if err == nil {
			t.Errorf("ParseDSN(%q) accepted a bad DSN", bad)
			continue
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("error %q echoes the DSN", err)
		}
	}
}
