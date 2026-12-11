// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package selfreport forwards the server's own Error-level log records and
// recovered panics to a KissOPS project over the Sentry envelope protocol,
// given a KISSOPS_SELF_DSN. Stdlib only: no Sentry SDK dependency.
package selfreport

import (
	"errors"
	"net/url"
	"strings"
)

// ParseDSN turns a KissOPS DSN into the envelope endpoint and the ingest key.
// Errors name what is missing and never quote the DSN: it carries the token.
func ParseDSN(dsn string) (endpoint, key string, err error) {
	u, perr := url.Parse(dsn)
	if perr != nil || u.Scheme == "" || u.Host == "" {
		return "", "", errors.New("KISSOPS_SELF_DSN: not a URL with a scheme and host")
	}
	if u.User == nil || u.User.Username() == "" {
		return "", "", errors.New("KISSOPS_SELF_DSN: missing ingest token")
	}
	i := strings.LastIndex(u.Path, "/")
	if i < 0 || u.Path[i+1:] == "" {
		return "", "", errors.New("KISSOPS_SELF_DSN: missing project id in path")
	}
	return u.Scheme + "://" + u.Host + u.Path[:i] + "/api/" + u.Path[i+1:] + "/envelope/", u.User.Username(), nil
}
