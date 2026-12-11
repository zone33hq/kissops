// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package privacy holds KissOPS's data-protection rules.
//
// Shield runs at ingest, before an event is grouped, stored, archived or
// shown in the live tail. It removes only what it can recognise with near
// certainty: values under credential-like key names in structured data
// (IsSensitiveKey), sensitive URL query parameters, and credential shapes in
// any string (private key blocks, JWTs, Bearer and Basic credentials, URL
// userinfo, webhook URLs, prefixed API keys, card numbers). It does not
// guess key=value pairs in free text, and it does not detect personal data,
// which is left for Lens. There is one canonical ruleset and no setting,
// pinned by the tests in this package.
//
// Lens runs at egress, on what an agent key reads from /api/v1/agent/*. It
// replaces personal data with pseudonyms that are stable within an org
// (‹email:3f9a1c20b4›): the user fields of an error event, and emails,
// public IPs, E.164 phone numbers and IBANs in free text. It does not detect
// names or addresses, and it never changes stored data. A nil *Lens is raw
// mode.
//
// Shielding shielded data changes nothing. String is idempotent on
// realistic input; a pathological glued shape (for instance
// "a@b.co.x@c.io" or "2001:db8::198.51.100.23:443") may tokenize further
// on a second pass.
package privacy
