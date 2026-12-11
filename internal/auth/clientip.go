// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// ParseCIDRs parses a comma-separated CIDR list such as
// "172.16.0.0/12, 10.0.0.0/8". Empty input is an empty list.
func ParseCIDRs(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("trusted proxies: %q is not a CIDR", part)
		}
		out = append(out, n)
	}
	return out, nil
}

// ClientIP is the address to throttle on. It is RemoteAddr unless RemoteAddr
// is inside trusted, in which case the rightmost X-Forwarded-For entry is
// the client: that is the hop the trusted proxy itself appended. Anything
// further left was supplied by whoever sent the request and is not believed.
func ClientIP(r *http.Request, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !inAny(ip, trusted) {
		return host
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return host
	}
	parts := strings.Split(xff, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if net.ParseIP(last) == nil {
		return host
	}
	return last
}

func inAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

type clientIPKey struct{}

// ClientIPMiddleware resolves the client address once per request, with the
// same trusted-proxy rule as ClientIP, and stores it in the request context
// for RequestIP. Mounted outermost, so every handler sees the same answer.
func ClientIPMiddleware(trusted []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), clientIPKey{}, ClientIP(r, trusted))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequestIP is the client address ClientIPMiddleware resolved for r. Without
// the middleware (a handler under test) it is RemoteAddr's host: a proxy's
// X-Forwarded-For is never believed by default.
func RequestIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	return ClientIP(r, nil)
}
