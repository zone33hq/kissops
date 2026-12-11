// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"net/http"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// canSeeSecrets reports whether the caller may read ingest secrets: server
// DSNs, ingest tokens, routing-key tokens and ping tokens. Owners and admins
// may; a kops_ principal carries a synthetic admin membership and may too;
// responders and viewers see prefixes only (token-model spec, D5).
func canSeeSecrets(r *http.Request) bool {
	uid, ok := auth.UserFromContext(r.Context())
	if !ok {
		return false
	}
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		return false
	}
	ms, _ := auth.MembershipsFromContext(r.Context())
	return domain.CanManageOrg(ms, orgID, uid)
}
