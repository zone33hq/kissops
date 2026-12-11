// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import "strings"

// Classification decides how an env var appears in a bundle.
type Classification string

const (
	// ClassSafe is emitted verbatim. Reserved for values that are operational
	// facts about the deployment, never about its users or its customers.
	ClassSafe Classification = "safe"
	// ClassSecret is emitted as "set" or "unset" and never by value.
	ClassSecret Classification = "secret"
)

// EnvClassification is the allowlist. A key absent from this map does not
// appear in a bundle at all — not as "set", not as a name. That is the
// deliberate default: a new configuration key is invisible to support until
// someone decides what it is, and config_allowlist_test.go makes that decision
// mandatory rather than optional.
var EnvClassification = map[string]Classification{
	// --- deployment shape: safe, and the reason the file is worth having ---
	"DEPLOY_MODE":                          ClassSafe,
	"KISSOPS_BACKEND":                      ClassSafe,
	"KISSOPS_DEBUG_BAR":                    ClassSafe,
	"SESSION_DAYS":                         ClassSafe,
	"SMTP_PORT":                            ClassSafe,
	"OVH_ENDPOINT":                         ClassSafe,
	"KISSOPS_OUTBOUND_ALLOW_PRIVATE":       ClassSafe,
	"KISSOPS_INGEST_RATE_PER_MINUTE":       ClassSafe,
	"KISSOPS_ENDPOINT_PERF_FLUSH_INTERVAL": ClassSafe,
	"KISSOPS_ARCHIVE_ENABLED":              ClassSafe,
	"KISSOPS_ARCHIVE_PROVIDER":             ClassSafe,
	"KISSOPS_ARCHIVE_REGION":               ClassSafe,
	"KISSOPS_ARCHIVE_CATEGORIES":           ClassSafe,
	"KISSOPS_ARCHIVE_PATH_STYLE":           ClassSafe,
	"KISSOPS_ARCHIVE_SSE":                  ClassSafe,
	"KISSOPS_ARCHIVE_SEAL_LAG":             ClassSafe,
	"KISSOPS_ARCHIVE_GRACE_DAYS":           ClassSafe,
	"KISSOPS_ARCHIVE_SCAN_MAX_OBJECTS":     ClassSafe,
	"KISSOPS_ARCHIVE_SCAN_MAX_BYTES":       ClassSafe,
	"KISSOPS_ARCHIVE_SCAN_TIMEOUT":         ClassSafe,
	"KISSOPS_RLS_STRICT":                   ClassSafe,

	// --- credentials ---
	"COOKIE_SECRET":              ClassSecret,
	"INIT_ADMIN_PASSWORD":        ClassSecret,
	"SMTP_USER":                  ClassSecret,
	"SMTP_PASS":                  ClassSecret,
	"ARCHIVE_SECRET_KEY":         ClassSecret,
	"KISSOPS_ARCHIVE_ACCESS_KEY": ClassSecret,
	"KISSOPS_ARCHIVE_SECRET_KEY": ClassSecret,
	"OVH_APPLICATION_KEY":        ClassSecret,
	"OVH_APPLICATION_SECRET":     ClassSecret,
	"OVH_CONSUMER_KEY":           ClassSecret,
	"ELKS_API_USERNAME":          ClassSecret,
	"ELKS_API_PASSWORD":          ClassSecret,
	"ELKS_CALLBACK_SECRET":       ClassSecret,
	// KISSOPS_SUPPORT_TOKEN tags an upload for the SLA queue. It cannot read
	// or authenticate anything and cannot reach another customer's bundle, so
	// a leak is annoying (a stranger files tickets in the customer's name),
	// not dangerous — but it is still a credential we minted, not a fact
	// about the deployment, so it reports as "set"/"unset" like the others
	// here.
	"KISSOPS_SUPPORT_TOKEN": ClassSecret,

	// --- names a person: an email address or a phone number ---
	"INIT_ADMIN_EMAIL":        ClassSecret,
	"SMTP_FROM":               ClassSecret,
	"OVH_SMS_SENDER":          ClassSecret,
	"ELKS_FROM_NUMBER":        ClassSecret,
	"KISSOPS_INSTANCE_ADMINS": ClassSecret,

	// KISSOPS_LOG_FORMAT is "text" or "json": a format switch, nothing secret.
	"KISSOPS_LOG_FORMAT": ClassSafe,

	// --- a URL, a hostname, a bucket, a path or an account identifier.
	// The global rule is that no bundle carries a URL, and an internal
	// hostname ("mail.internal.hospital.fr") or a bucket named after the
	// customer leaks as much as one. "set"/"unset" still answers the
	// question support actually asks: is this configured at all?
	"BASE_URL": ClassSecret,
	// HTTP_ADDR is a bind address, and on the deployments that matter it is
	// an internal one: ":8080" says nothing, but "10.4.2.17:8080" names a
	// host on the operator's private network. The same rule already made
	// BASE_URL, SMTP_HOST and SQLITE_PATH secret, and "set"/"unset" answers
	// what support actually asks of it.
	"HTTP_ADDR":                ClassSecret,
	"SMTP_HOST":                ClassSecret,
	"SQLITE_PATH":              ClassSecret,
	"KISSOPS_AGENT_DIR":        ClassSecret,
	"KISSOPS_PG_URL":           ClassSecret,
	"KISSOPS_PG_ADMIN_URL":     ClassSecret,
	"KISSOPS_TRUSTED_PROXIES":  ClassSecret,
	"KISSOPS_ARCHIVE_ENDPOINT": ClassSecret,
	"KISSOPS_ARCHIVE_BUCKET":   ClassSecret,
	"KISSOPS_ARCHIVE_PREFIX":   ClassSecret,
	"OVH_SMS_SERVICE_NAME":     ClassSecret,
	"ELKS_VOICE_CALLBACK_BASE": ClassSecret,
	// KISSOPS_SUPPORT_URL was classified ClassSafe on the reading that it
	// names our intake, not the customer's infrastructure. That reading was
	// wrong, and it contradicted the rule stated at the top of this section.
	// It is a free-form value the operator sets, and classification is
	// enforced against the actual environment rather than against intent: a
	// customer pointing it at an internal relay
	// ("https://relay.internal.hospital.fr/kissops?customer=...&k=...") is
	// this product's exact persona, and that whole string travelled verbatim
	// in config.json — inside the bundle that was then uploaded. Support
	// already knows its own intake address, so "set"/"unset" answers the only
	// question anyone asks of it.
	"KISSOPS_SUPPORT_URL": ClassSecret,

	// The outbound proxy names an internal host and may carry a password in
	// its userinfo; the no-proxy list names internal hosts and networks.
	// "set" is what support needs: is a proxy in play?
	"KISSOPS_OUTBOUND_PROXY":    ClassSecret,
	"KISSOPS_OUTBOUND_NO_PROXY": ClassSecret,

	// KISSOPS_SELF_DSN carries an ingest token: shown as set/unset only.
	"KISSOPS_SELF_DSN": ClassSecret,

	// A path, like SQLITE_PATH: set/unset only. The count is a plain number.
	"KISSOPS_BACKUP_DIR":  ClassSecret,
	"KISSOPS_BACKUP_KEEP": ClassSafe,
}

// ClassifyEnv renders an environment as a bundle-safe map.
//
// Unknown keys are dropped without trace: the machine's whole environment is
// in scope here, including whatever unrelated credentials the operator's
// deployment happens to export.
func ClassifyEnv(environ []string) map[string]string {
	out := map[string]string{}
	for _, kv := range environ {
		key, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch EnvClassification[key] {
		case ClassSafe:
			out[key] = value
		case ClassSecret:
			if value == "" {
				out[key] = "unset"
			} else {
				out[key] = "set"
			}
		}
	}
	return out
}
