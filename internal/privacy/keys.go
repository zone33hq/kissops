// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"strings"
	"unicode"
)

// Filtered replaces every value Shield removes. It is the marker Sentry uses,
// so people moving from Sentry recognise it.
const Filtered = "[Filtered]"

// sensitiveSegments are key-name segments that mark a credential. The list
// follows Sentry's default server-side scrubber, matched per segment instead
// of per substring so "author" and "tokens_used" survive.
var sensitiveSegments = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "passphrase": true,
	"secret": true, "token": true, "apikey": true, "auth": true,
	"authorization": true, "credential": true, "credentials": true,
	"session": true, "sessionid": true, "csrf": true, "xsrf": true,
	"cookie": true, "cvv": true, "cvc": true, "jwt": true,
	"signature": true, "privatekey": true, "cardnumber": true, "creditcard": true,
	"accesskey": true, "accountkey": true, "sharedaccesskey": true, "sig": true,
}

// sensitivePairs are adjacent segments that only mark a credential together.
var sensitivePairs = map[[2]string]bool{
	{"api", "key"}:     true,
	{"private", "key"}: true,
	{"card", "number"}: true,
	{"credit", "card"}: true,
	{"sentry", "key"}:  true,
	{"access", "key"}:  true,
	{"account", "key"}: true,
}

// IsSensitiveKey reports whether a map key, header name or query parameter
// names a credential. The name is split on '_', '-', '.', ':' and space and at
// lower-to-upper camelCase boundaries, then each segment (and each adjacent
// pair) is looked up, so "accessToken", "X-Api-Key" and "session_id" match
// while "author" does not.
func IsSensitiveKey(name string) bool {
	segs := keySegments(name)
	for i, s := range segs {
		if sensitiveSegments[s] {
			return true
		}
		if i > 0 && sensitivePairs[[2]string{segs[i-1], s}] {
			return true
		}
	}
	return false
}

func keySegments(name string) []string {
	var segs []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, cur.String())
			cur.Reset()
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ':' || r == ' ':
			flush()
		case unicode.IsUpper(r):
			if i > 0 && unicode.IsLower(runes[i-1]) {
				flush()
			}
			cur.WriteRune(unicode.ToLower(r))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return segs
}
