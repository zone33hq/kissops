// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import "testing"

func TestIsInstanceOperator(t *testing.T) {
	admins := []string{"ops@kissops.example", "jo@x.fr"}
	cases := []struct {
		name   string
		saas   bool
		admins []string
		email  string
		want   bool
	}{
		{"self-hosted: every caller who reached here is an owner", false, nil, "anyone@x.fr", true},
		{"self-hosted ignores the list", false, admins, "other@x.fr", true},
		{"saas: listed", true, admins, "jo@x.fr", true},
		{"saas: listed, login email in another case", true, admins, "Jo@X.fr", true},
		{"saas: login email with surrounding spaces", true, admins, " jo@x.fr ", true},
		{"saas: not listed", true, admins, "customer@acme.io", false},
		{"saas: list unset fails closed", true, nil, "jo@x.fr", false},
		{"saas: empty email never matches", true, []string{""}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsInstanceOperator(tc.saas, tc.admins, tc.email); got != tc.want {
				t.Fatalf("IsInstanceOperator(%v, %v, %q) = %v, want %v", tc.saas, tc.admins, tc.email, got, tc.want)
			}
		})
	}
}
