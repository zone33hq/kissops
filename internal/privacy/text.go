// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	// pemRe matches PEM, OpenSSH and PGP private key blocks. A block cut
	// before its END line runs to the end of the text.
	pemRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)`)

	// jwtRe matches a JWT: three base64url parts, the first a JSON header.
	jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)

	// authSchemeRe matches "Bearer" or "Basic", blanks, then a token68
	// credential (RFC 7235) that ends the text or is followed by whitespace,
	// a quote, a backslash or list/delimiter punctuation. Group 1 is the
	// scheme word, group 2 the credential. A run that goes on with other
	// characters ("Basic status=200") is not a credential.
	authSchemeRe = regexp.MustCompile("(?i)\\b(bearer|basic)[ \\t]+([A-Za-z0-9._~+/-]+=*)(?:[\\s\"'`\\\\,;:|)\\]}<>&]|$)")

	// userinfoRe matches URL userinfo: scheme://, then everything up to the
	// last '@' before the next '/', '?', '#' or whitespace. Allowing '@'
	// inside the run (instead of excluding it) makes the greedy match run
	// past a '@' inside the password to the real userinfo delimiter, so
	// "user:p@ssw0rd@host" is not cut at the first '@'.
	userinfoRe = regexp.MustCompile("([A-Za-z][A-Za-z0-9+.-]*://)[^/\\s\"'`<>?#]+@")

	slackHookRe   = regexp.MustCompile(`(https://hooks\.slack\.com/(?:services|workflows|triggers)/)[A-Za-z0-9/]+`)
	discordHookRe = regexp.MustCompile(`(https://(?:discord|discordapp)\.com/api/(?:v\d+/)?webhooks/)\d+/[A-Za-z0-9_-]+`)

	// prefixRe matches API keys by their well-known prefix or shape. Each
	// group uses the alphabet and minimum length of the keys it actually
	// mints, so a prefix does not eat a longer snake_case name that merely
	// starts with it ("kops_cluster_name", "sk_test_mode_enabled"). npm
	// tokens need exactly 36 alphanumerics, because npm_ also starts
	// environment variable names such as npm_package_version.
	prefixRe = regexp.MustCompile(
		// Stripe-shaped: alphanumeric body only, so "sk_test_mode_enabled"
		// (an underscore-joined name) is not a key.
		`\b(?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9]{10,}` +
			// GitHub classic tokens: alphanumeric body only.
			`|\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{30,}` +
			// GitHub fine-grained PATs: body may hold underscores.
			`|\bgithub_pat_[A-Za-z0-9_]{30,}` +
			// KissOPS keys: "kops_"/"kagt_" + exactly the 32 chars randID(24)
			// (base64url) mints. See internal/web/handlers/apikeys_api.go.
			`|\b(?:kops_|kagt_)[A-Za-z0-9_-]{32}` +
			// Other hyphen-style vendor prefixes.
			`|\b(?:glpat-|xox[abprs]-|sk-ant-|sk-proj-|sk-svcacct-|sk-admin-)[A-Za-z0-9_-]{10,}` +
			`|\bnpm_[A-Za-z0-9]{36}\b|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`)

	// queryParamRe finds a query parameter name: '?', '&' or '#' (a
	// fragment, where OAuth implicit-flow tokens land), the name, '='.
	queryParamRe = regexp.MustCompile(`[?&#]([^?&=#\s"'<>]+)=`)

	// cardRe matches a candidate card number: 13 to 19 contiguous digits, or
	// 4-4-4-4 or 4-6-5 digit groups joined by one space or one hyphen used
	// throughout.
	cardRe = regexp.MustCompile(`\b(?:\d{13,19}|\d{4} \d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4}-\d{4}|\d{4} \d{6} \d{5}|\d{4}-\d{6}-\d{5})\b`)
)

// keyPrefixes holds a literal that every prefixRe match contains. The
// regexps are only run on text that holds the literal they need, which keeps
// clean log lines cheap.
var keyPrefixes = []string{"kops_", "kagt_", "sk_", "rk_live_", "rk_test_", "whsec_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "sk-", "npm_", "AKIA", "AIza", "SG."}

// queryValueStop lists the bytes that end a query parameter value.
const queryValueStop = "&#\"'<> \t\n\v\f\r"

// ShieldString removes credentials from a string. Each match becomes
// Filtered. The rules run in this order, each on the output of the one
// before:
//
//  1. PEM, OpenSSH and PGP private key blocks.
//  2. JWTs.
//  3. "Bearer <token>" with a token of 8 characters or more, and
//     "Basic <token>" when the token also looks like base64.
//  4. URL userinfo: "scheme://user:pass@" becomes "scheme://[Filtered]@".
//  5. Slack and Discord webhook URLs.
//  6. API keys with a well-known prefix or shape.
//  7. Query parameters whose name is sensitive (IsSensitiveKey):
//     "?token=abc&lang=fr" becomes "?token=[Filtered]&lang=fr".
//  8. Card numbers: issuer prefix, that issuer's length and a Luhn check.
//
// Nothing else is parsed: "password=hunter2" in plain text is kept, because
// guessing pairs in free text destroys telemetry. No rule matches
// [Filtered], so a second pass changes nothing.
func ShieldString(s string) string {
	if strings.Contains(s, "-----BEGIN") {
		s = pemRe.ReplaceAllString(s, Filtered)
	}
	if strings.Contains(s, "eyJ") {
		s = jwtRe.ReplaceAllString(s, Filtered)
	}
	if lower := strings.ToLower(s); strings.Contains(lower, "bearer") || strings.Contains(lower, "basic") {
		s = filterAuthScheme(s)
	}
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		s = userinfoRe.ReplaceAllString(s, "${1}"+Filtered+"@")
	}
	if strings.Contains(s, "hooks.slack.com/") {
		s = slackHookRe.ReplaceAllString(s, "${1}"+Filtered)
	}
	if strings.Contains(s, "webhooks/") {
		s = discordHookRe.ReplaceAllString(s, "${1}"+Filtered)
	}
	if containsAny(s, keyPrefixes) {
		s = prefixRe.ReplaceAllString(s, Filtered)
	}
	// Cards run before the query rule: a card number inside a query value
	// ("?card_number=4111 1111 1111 1111") must be Luhn-checked and replaced
	// whole, before the query rule's stop-set (which does not include space)
	// would otherwise hand it only the first space-separated group.
	if digitCount(s) >= 13 {
		s = filterCards(s)
	}
	if strings.Contains(s, "=") && strings.ContainsAny(s, "?&#") {
		s = filterQuery(s)
	}
	return s
}

// ShieldQuery is ShieldString for a raw query string or a form-encoded body,
// without the leading '?': "token=abc&lang=fr" becomes
// "token=[Filtered]&lang=fr".
func ShieldQuery(q string) string {
	return ShieldString("&" + q)[1:]
}

// filterAuthScheme replaces the credential after "Bearer" or "Basic". A
// Bearer credential needs 8 characters; a Basic credential also has to look
// like base64 (looksLikeCredential), so "basic authentication required" is
// kept. A skipped match resumes right after its scheme word, so "Basic Basic
// dXNlcjpwYXNz" is still found.
func filterAuthScheme(s string) string {
	var b strings.Builder
	last := 0
	for pos := 0; pos < len(s); {
		m := authSchemeRe.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		tokStart, tokEnd := pos+m[4], pos+m[5]
		tok := s[tokStart:tokEnd]
		if len(tok) < 8 || strings.EqualFold(s[pos+m[2]:pos+m[3]], "basic") && !looksLikeCredential(tok) {
			pos += m[3]
			continue
		}
		b.WriteString(s[last:tokStart])
		b.WriteString(Filtered)
		last, pos = tokEnd, tokEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// looksLikeCredential separates "Basic dXNlcjpwYXNz" from "basic
// authentication": a credential is long, or carries digits or base64
// symbols, or mixes case after its first letter.
func looksLikeCredential(tok string) bool {
	if len(tok) >= 20 || strings.ContainsAny(tok, "0123456789+/=") {
		return true
	}
	rest := tok[1:]
	return strings.ToLower(rest) != rest && strings.ToUpper(rest) != rest
}

// filterQuery replaces the value of every query parameter whose name is
// sensitive. The value runs to the next '&', '#', quote, '<', '>' or
// whitespace. The search resumes right after each '=', so a sensitive
// parameter inside another parameter's value ("?next=/login?token=abc") is
// found too.
func filterQuery(s string) string {
	var b strings.Builder
	last := 0
	for pos := 0; pos < len(s); {
		m := queryParamRe.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		name := s[pos+m[2] : pos+m[3]]
		start := pos + m[1]
		pos = start
		if !IsSensitiveKey(name) {
			continue
		}
		end := len(s)
		if i := strings.IndexAny(s[start:], queryValueStop); i >= 0 {
			end = start + i
		}
		if end == start || s[start:end] == Filtered {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(Filtered)
		last, pos = end, end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// filterCards replaces every candidate that cardRe finds and isCard accepts.
// When a grouped candidate is rejected, the search resumes after its first
// group, so "1234 4111 1111 1111 1111" still finds the card behind the
// first group.
func filterCards(s string) string {
	var b strings.Builder
	last := 0
	for pos := 0; pos < len(s); {
		loc := cardRe.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		start, end := pos+loc[0], pos+loc[1]
		match := s[start:end]
		if !isCard(strings.Map(dropSeparator, match)) {
			pos = end
			if i := strings.IndexAny(match, " -"); i >= 0 {
				pos = start + i
			}
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(Filtered)
		last, pos = end, end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// dropSeparator is a strings.Map function that removes card group
// separators.
func dropSeparator(r rune) rune {
	if r == ' ' || r == '-' {
		return -1
	}
	return r
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func digitCount(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n++
		}
	}
	return n
}

// isCard reports whether d, 13 to 19 digits, is a card number: an issuer
// prefix with that issuer's length, and a valid Luhn checksum.
func isCard(d string) bool {
	return len(d) >= 13 && len(d) <= 19 && cardValid(d) && luhn(d)
}

// cardValid reports whether d both starts with a payment-network issuer
// prefix and has that issuer's expected length: Visa (16 or 19), Mastercard
// (16), Amex (15), Maestro, Discover, UnionPay and JCB (16-19), Diners
// (14-19). Checking the length as well keeps 13-digit numbers such as
// "4222222222222", and most numeric ids and unix millisecond timestamps, out
// of the card rule.
func cardValid(d string) bool {
	n := len(d)
	p := func(k int) int { v, _ := strconv.Atoi(d[:k]); return v }
	switch {
	case d[0] == '4':
		return n == 16 || n == 19
	case p(2) >= 51 && p(2) <= 55, p(4) >= 2221 && p(4) <= 2720:
		return n == 16
	case p(2) == 34, p(2) == 37:
		return n == 15
	case p(4) == 5018, p(4) == 5020, p(4) == 5038, p(4) == 5893, p(4) == 6304, p(4) == 6759, p(4) >= 6761 && p(4) <= 6763:
		return n >= 16 && n <= 19
	case p(4) == 6011, p(2) == 65, p(3) >= 644 && p(3) <= 649, p(2) == 62:
		return n >= 16 && n <= 19
	case p(4) >= 3528 && p(4) <= 3589:
		return n >= 16 && n <= 19
	case p(2) == 36, p(2) == 38, p(3) >= 300 && p(3) <= 305:
		return n >= 14 && n <= 19
	}
	return false
}

func luhn(d string) bool {
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}
