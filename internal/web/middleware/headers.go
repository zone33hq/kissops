// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package middleware

import "net/http"

// SecurityHeaders sets the response headers the app owns on every response.
// Content-Security-Policy is deliberately absent here: the app templates carry
// inline event handlers that need nonces first. The public status pages,
// which have none, set a strict one themselves (handlers.StatusPageCSP).
// HSTS is emitted only
// when the operator told us the public origin is https, since it is a
// promise browsers cache for a year.
func SecurityHeaders(hsts bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			if hsts {
				h.Set("Strict-Transport-Security", "max-age=31536000")
			}
			next.ServeHTTP(w, r)
		})
	}
}
