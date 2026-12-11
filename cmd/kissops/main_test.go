// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"errors"
	"flag"
	"testing"
)

func TestParseArgs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want command
	}{
		{nil, command{name: "serve"}},
		{[]string{"serve"}, command{name: "serve"}},
		{[]string{"seed-demo"}, command{name: "seed-demo"}},
		{[]string{"rename-user", "a@x", "b@x"}, command{name: "rename-user", arg1: "a@x", arg2: "b@x"}},
		{[]string{"set-password", "a@x", "s3cretpw"}, command{name: "set-password", arg1: "a@x", arg2: "s3cretpw"}},
		{[]string{"create-apikey"}, command{name: "create-apikey", apiKeyOrg: "self", apiKeyName: "cli"}},
		{[]string{"create-apikey", "--org", "o1", "--name", "ci"}, command{name: "create-apikey", apiKeyOrg: "o1", apiKeyName: "ci"}},
		{[]string{"support-bundle", "--check"}, command{name: "support-bundle", supportCheck: true}},
		{[]string{"support-bundle", "--out", "/out/b.tar.gz"}, command{name: "support-bundle", supportOut: "/out/b.tar.gz"}},
		{[]string{"backup", "--out", "/b", "--keep", "3"}, command{name: "backup", backupOut: "/b", backupKeep: 3}},
		{[]string{"help"}, command{name: "help"}},
	} {
		got, err := parseArgs(tc.args)
		if err != nil {
			t.Errorf("parseArgs(%q): %v", tc.args, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseArgs(%q) = %+v, want %+v", tc.args, got, tc.want)
		}
	}
}

func TestParseArgsRejects(t *testing.T) {
	for _, args := range [][]string{
		{"nope"},
		{"-seed-demo"}, // the old flag spelling is gone, not aliased
		{"rename-user", "only-one@x"},
		{"seed-demo", "extra"},
		{"create-apikey", "--bogus"},
	} {
		if _, err := parseArgs(args); err == nil || errors.Is(err, flag.ErrHelp) {
			t.Errorf("parseArgs(%q) = nil error, want one", args)
		}
	}
}
