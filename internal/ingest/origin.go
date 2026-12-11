// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"net/http"
	"net/url"
	"strings"
)

// OriginAllowed reports whether origin (the request's Origin header) is
// accepted by list, a comma-separated allowlist of exact origins
// ("https://app.example.com", port included when non-default) and host
// wildcards ("*.example.com", any scheme, any depth of subdomain). An empty
// list allows every origin, including none. A non-empty list refuses an
// empty or "null" origin: a public key with an allowlist is meant for pages,
// and a request with no origin is not one (token-model spec, D3).
//
// This is abuse reduction, not a security boundary: curl can send any
// Origin. Sentry says the same about its allowed domains.
func OriginAllowed(list, origin string) bool {
	list = strings.TrimSpace(list)
	if list == "" {
		return true
	}
	origin = strings.ToLower(strings.TrimSpace(origin))
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	for _, entry := range strings.Split(list, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		switch {
		case entry == "":
			continue
		case strings.HasPrefix(entry, "*."):
			if strings.HasSuffix(host, entry[1:]) { // ".example.com"
				return true
			}
		case entry == origin:
			return true
		}
	}
	return false
}

// maxOriginLen bounds an Origin value at the two places sentry.go hands one
// onward for keeps: echoed into Access-Control-Allow-Origin (setCORS, both
// the normal request path and the OPTIONS preflight) and persisted verbatim
// by RecordBrowserMisuse for the tripwire (a later task renders that in a
// banner). Matching against the allowlist (OriginAllowed) runs on the raw
// value first — truncating before the match would let a real, if
// implausibly long, allowed origin get 403'd by its own length — so the cap
// applies only where the value is about to be reflected or stored. A real
// origin is a few dozen bytes.
const maxOriginLen = 255

// truncateOrigin caps an Origin header value at maxOriginLen. Called at each
// point sentry.go is about to echo or persist one: setCORS and recordMisuse.
func truncateOrigin(o string) string {
	if len(o) > maxOriginLen {
		return o[:maxOriginLen]
	}
	return o
}

// browserOrigin returns the origin a browser sent, or "" for a non-browser
// client. Browsers set Origin on every cross-origin POST; the Sentry SDK's
// POST is one. Sec-Fetch-Site is the belt to that brace: every modern
// browser sends it and no backend SDK does, so a request carrying it with no
// Origin still reads as a browser.
func browserOrigin(r *http.Request) string {
	if o := r.Header.Get("Origin"); o != "" {
		return o
	}
	if r.Header.Get("Sec-Fetch-Site") != "" {
		return "(unknown origin)"
	}
	return ""
}
