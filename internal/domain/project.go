// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

type Project struct {
	ID    ProjectID
	OrgID OrgID
	// DSNID is a server-wide sequential integer used in Sentry-compatible DSNs.
	// Sentry SDKs hard-require the project portion of a DSN to be a positive
	// integer (regex \d+), so this is what gets emitted in the DSN URL.
	DSNID     int64
	Slug      string
	Name      string
	CreatedAt time.Time
	// PolicyID overrides the org-default escalation policy for alerts from this
	// project. Nil means "use the org default".
	PolicyID *EscalationPolicyID `json:"policy_id,omitempty"`
	// SnoozedUntil silences alert notifications for this project until the
	// given time. Nil/past means notifications fire normally.
	SnoozedUntil *time.Time `json:"snoozed_until,omitempty"`
}

// Token kinds. A server token is the userinfo of KISSOPS_DSN and is accepted
// by every ingest route. A public token (prefix pub_) is accepted by the two
// Sentry routes for error events only, and may be shipped in a browser
// bundle.
const (
	TokenKindServer = "server"
	TokenKindPublic = "public"
)

type IngestToken struct {
	ID        IngestTokenID
	OrgID     OrgID
	ProjectID ProjectID
	Token     string // opaque, indexed; this is the secret presented by SDKs
	// Kind is TokenKindServer or TokenKindPublic. Empty reads as server so
	// callers built before kinds existed keep their meaning.
	Kind string
	// Name is a human label for public tokens ("web", "ios"); kissops-cli apply
	// keys its managed key on it. Empty for server tokens.
	Name string
	// AllowedOrigins is a comma-separated list of exact origins or *.host
	// wildcards; empty means any origin. Public tokens only.
	AllowedOrigins string
	// BrowserMisuseAt and BrowserMisuseOrigin record the last time a server
	// token was presented by a browser: the tripwire of the token-model spec.
	BrowserMisuseAt     *time.Time
	BrowserMisuseOrigin string
	CreatedAt           time.Time
	RevokedAt           *time.Time
}

// IsPublic reports whether the token is a public DSN.
func (t IngestToken) IsPublic() bool { return t.Kind == TokenKindPublic }

// ActiveServerToken returns the first unrevoked SERVER token, or nil. Public
// tokens never qualify: they are refused on every route the callers of this
// helper build snippets for.
func ActiveServerToken(tokens []IngestToken) *IngestToken {
	for i := range tokens {
		if tokens[i].RevokedAt == nil && !tokens[i].IsPublic() {
			return &tokens[i]
		}
	}
	return nil
}

// NewTokenValue returns n random bytes as lowercase hex. Ingest tokens (server
// and public) must stay DSN-safe for every Sentry SDK: the JavaScript SDKs
// parse the DSN with a regex whose key part is \w+, so base64url's "-" breaks
// them ("Invalid Sentry Dsn"). Hex is the alphabet Sentry's own keys use.
func NewTokenValue(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}
