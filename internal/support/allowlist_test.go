// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"strings"
	"testing"
)

func TestClassifyEnvNeverEmitsASecretValue(t *testing.T) {
	got := ClassifyEnv([]string{
		"SMTP_PASS=hunter2",
		"COOKIE_SECRET=deadbeef",
		"OVH_APPLICATION_SECRET=s3cret",
		"DEPLOY_MODE=self_hosted",
	})
	for _, secret := range []string{"hunter2", "deadbeef", "s3cret"} {
		for k, v := range got {
			if v == secret {
				t.Fatalf("key %s leaked a secret value %q", k, v)
			}
		}
	}
	if got["SMTP_PASS"] != "set" {
		t.Fatalf("SMTP_PASS = %q, want \"set\"", got["SMTP_PASS"])
	}
	if got["DEPLOY_MODE"] != "self_hosted" {
		t.Fatalf("DEPLOY_MODE = %q, want the verbatim safe value", got["DEPLOY_MODE"])
	}
}

func TestClassifyEnvReportsUnsetSecretsAsUnset(t *testing.T) {
	got := ClassifyEnv([]string{"SMTP_PASS="})
	if got["SMTP_PASS"] != "unset" {
		t.Fatalf("empty secret = %q, want \"unset\"", got["SMTP_PASS"])
	}
}

// TestHTTPAddrIsNotEmittedByValue pins a reclassification. HTTP_ADDR was
// safe, on the reading that a bind address is a deployment fact — but it
// holds an internal IP as often as it holds ":8080", and an internal IP names
// a host on the operator's private network. The same rule already made
// BASE_URL, SMTP_HOST and SQLITE_PATH secret.
func TestHTTPAddrIsNotEmittedByValue(t *testing.T) {
	got := ClassifyEnv([]string{"HTTP_ADDR=10.4.2.17:8080"})
	if got["HTTP_ADDR"] != "set" {
		t.Fatalf("HTTP_ADDR = %q, want \"set\" — a bind address can be an internal host", got["HTTP_ADDR"])
	}
}

// TestSupportURLIsNotEmittedByValue pins the second reclassification, and the
// worse one: KISSOPS_SUPPORT_URL was ClassSafe, so its value travelled
// verbatim in config.json — inside the bundle the Send button then uploads.
// It is a free-form value the operator sets, and a customer
// pointing it at an internal relay, with a customer identifier and an upload
// key in the query, is this product's exact persona. Support already knows
// its own intake address; "set"/"unset" answers the only question anyone
// asks of it.
func TestSupportURLIsNotEmittedByValue(t *testing.T) {
	const configured = "https://relay.internal.hospital.fr/intake?customer=acme-hospital-internal&k=s3cr3t-upload-key"
	got := ClassifyEnv([]string{"KISSOPS_SUPPORT_URL=" + configured})
	if got["KISSOPS_SUPPORT_URL"] != "set" {
		t.Fatalf("KISSOPS_SUPPORT_URL = %q, want \"set\"", got["KISSOPS_SUPPORT_URL"])
	}
	// Not just the whole string: no fragment of the operator's address may
	// survive anywhere in the classified map.
	for _, fragment := range []string{"relay.internal.hospital.fr", "acme-hospital-internal", "s3cr3t-upload-key", "intake"} {
		for k, v := range got {
			if strings.Contains(v, fragment) {
				t.Fatalf("key %s leaked %q from the configured support URL (value %q)", k, fragment, v)
			}
		}
	}
}

func TestClassifyEnvDropsEverythingUnknown(t *testing.T) {
	got := ClassifyEnv([]string{"HOME=/root", "AWS_SECRET_ACCESS_KEY=abc", "PATH=/usr/bin"})
	if len(got) != 0 {
		t.Fatalf("unknown keys must be dropped entirely, got %v", got)
	}
}
