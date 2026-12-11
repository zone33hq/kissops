// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"net/http"

	"github.com/zone33hq/kissops/internal/domain"
)

// requireServerToken refuses a public DSN on every ingest route but the two
// Sentry ones: a public token may only post error events (token-model spec,
// D1). It writes the 401 itself and returns false, so a handler reads
//
//	if !requireServerToken(w, tok) { return }
//
// right after its token lookup.
func requireServerToken(w http.ResponseWriter, tok *domain.IngestToken) bool {
	if tok == nil || !tok.IsPublic() {
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"public token","message":"a public DSN can only send error events; use the server DSN for this endpoint"}`))
	return false
}
