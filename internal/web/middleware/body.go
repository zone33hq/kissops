// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package middleware

import "net/http"

// MaxBody is the request-body cap for everything that is not ingest: login,
// forms and the JSON API. Their largest legitimate body (an escalation policy,
// a monitor) is a few kilobytes; 1 MiB leaves ample headroom while keeping a
// client from making the server buffer an arbitrarily large form or JSON
// document. Ingest endpoints are not wrapped: they enforce their own,
// larger, per-route limits.
const MaxBody int64 = 1 << 20

// LimitBody caps the request body at n bytes. A handler reading past the cap
// gets an *http.MaxBytesError from its decoder (or ParseForm) and the
// connection is closed after the response, so the rest is never read.
func LimitBody(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil && r.Body != http.NoBody {
				r.Body = http.MaxBytesReader(w, r.Body, n)
			}
			next.ServeHTTP(w, r)
		})
	}
}
