// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package publicurl is the base URL a reader uses to reach this instance, as
// the request shows it. It is shared by the web handlers (the snippets the UI
// hands out) and the installer (the scripts it serves), which cannot import
// the handlers package.
package publicurl

import (
	"net/http"
	"strings"
)

// DefaultBaseURL is BASE_URL's default: the base URL of an instance whose
// operator set none, right only on the machine it runs on.
const DefaultBaseURL = "http://localhost:8080"

// FromRequest returns the scheme and host r reached this instance on. The
// scheme is Scheme(r); the host is r.Host, as the client sent it, so a caller
// that puts it anywhere but a display URL must check it first.
func FromRequest(r *http.Request) string {
	return Scheme(r) + "://" + r.Host
}

// Scheme is https or http. r.TLS is nil behind the reverse proxy of every
// production deployment (Caddy, nginx, Traefik terminate TLS), so
// X-Forwarded-Proto comes first when it says http or https. It is a request
// header, only trustworthy behind a proxy you control, and is used for
// building URLs, never for an authorisation decision.
func Scheme(r *http.Request) string {
	// A proxy may send a comma-separated list; the client-most value is first.
	if fwd := r.Header.Get("X-Forwarded-Proto"); fwd != "" {
		if i := strings.IndexByte(fwd, ','); i >= 0 {
			fwd = fwd[:i]
		}
		if fwd = strings.TrimSpace(fwd); fwd == "https" || fwd == "http" {
			return fwd
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}
