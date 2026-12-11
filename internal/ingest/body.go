// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
)

// This file is the one place every ingest route reads its request body.
// readBody used to live in sentry.go, which made it look like a Sentry
// detail; it is not. The Sentry store and envelope endpoints, /v1/logs,
// /v1/alerts, all three /v1/agent routes and all three /v1/backup routes go
// through it, so a decoding change here reaches the whole ingest surface.

// maxBodyBytes caps the compressed read and the decompressed output alike.
const maxBodyBytes = 10 << 20

var (
	// errUnsupportedEncoding is answered with 415 rather than 400. The
	// difference matters: for a long time an encoding we could not decode
	// fell through as raw bytes, reached a parser, and surfaced as an
	// unexplained 400 with nothing logged anywhere — a Sentry SDK with the
	// brotli package installed lost every event that way while its logs kept
	// arriving. Naming the encoding turns half an hour of guessing into one
	// glance at the response.
	errUnsupportedEncoding = errors.New("unsupported Content-Encoding")

	// errBodyTooLarge replaces silent truncation. Reading exactly the cap and
	// handing the parser a half-payload produced the same unexplained 400;
	// brotli's ratios are far higher than gzip's, so an oversized body is
	// easier to hit now than it was.
	errBodyTooLarge = errors.New("body too large")
)

// readBody reads at most maxBodyBytes. It is readBodyMax with the default
// cap, kept so every existing caller stays untouched.
func readBody(r *http.Request) ([]byte, error) {
	return readBodyMax(r, maxBodyBytes)
}

// readBodyMax reads at most max bytes, decoding the transport encoding the
// client chose, and applies max to both the compressed read and the
// decompressed output. Sentry SDKs send gzip, or brotli whenever the brotli
// package is importable — the client picks, since Accept-Encoding negotiates
// responses, not requests. Anything else is refused by name.
func readBodyMax(r *http.Request, max int64) ([]byte, error) {
	// One byte past the cap, so a body that is exactly too big is detected
	// rather than silently trimmed to the limit.
	limited := io.LimitReader(r.Body, max+1)

	var src io.Reader = limited
	switch enc := strings.TrimSpace(r.Header.Get("Content-Encoding")); {
	case enc == "", strings.EqualFold(enc, "identity"):
		// Already plain.
	case strings.EqualFold(enc, "gzip"):
		gz, err := gzip.NewReader(limited)
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		defer gz.Close()
		src = gz
	case strings.EqualFold(enc, "br"):
		src = brotli.NewReader(limited)
	default:
		return nil, fmt.Errorf("%w: %q", errUnsupportedEncoding, enc)
	}

	body, err := io.ReadAll(io.LimitReader(src, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, errBodyTooLarge
	}
	return body, nil
}

// writeBodyError answers a readBody failure. Every ingest route shares it so
// the same cause gets the same status everywhere, and so that "we could not
// decode the transport" is distinguishable from "we decoded it and could not
// parse it" — which, until now, were both a bare 400.
func writeBodyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUnsupportedEncoding):
		http.Error(w, err.Error(), http.StatusUnsupportedMediaType)
	case errors.Is(err, errBodyTooLarge):
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
	default:
		http.Error(w, "bad body", http.StatusBadRequest)
	}
}
