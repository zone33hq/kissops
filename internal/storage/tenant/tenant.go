// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package tenant carries the active organisation on a context, so the storage
// layer can bind a database session to it.
//
// It exists as its own package because both ends need it and neither should
// depend on the other: HTTP middleware and background workers put the org in,
// the Postgres driver wrapper takes it out. It has no dependencies beyond
// context and the domain id types.
//
// The contract is fail-closed. Under Postgres row-level security an unset org
// leaves app.org_id NULL, every tenant policy evaluates to NULL, and the query
// returns no rows and writes nothing. So forgetting to scope is a loud
// zero-row bug in one request, never a silent cross-tenant read.
package tenant

import (
	"context"

	"github.com/zone33hq/kissops/internal/domain"
)

type ctxKey int

const (
	ctxKeyOrg ctxKey = iota
	ctxKeySystem
)

// With binds ctx to one organisation. Every request and every per-org worker
// pass through here.
func With(ctx context.Context, orgID domain.OrgID) context.Context {
	if orgID == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyOrg, orgID)
}

// From returns the bound organisation, if any.
func From(ctx context.Context) (domain.OrgID, bool) {
	v, ok := ctx.Value(ctxKeyOrg).(domain.OrgID)
	return v, ok && v != ""
}

// AsSystem marks an operation that is deliberately not tenant-scoped, and runs
// it on the privileged connection pool.
//
// There are exactly two kinds. Pre-auth lookups resolve a credential to an org
// and therefore cannot know it yet: session cookies, ingest tokens, routing
// keys, ping tokens, API keys, magic links, invitation tokens, public status
// page slugs. Instance-wide maintenance has no tenant at all: enumerating orgs
// for the worker fan-out, the diagnostics tables, partition upkeep.
//
// Anything else that reaches for this is a bug. The reason is not a parameter
// because it belongs in a comment at the call site, where a reviewer sees it.
func AsSystem(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeySystem, true)
}

// IsSystem reports whether ctx was marked by AsSystem.
func IsSystem(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKeySystem).(bool)
	return v
}
