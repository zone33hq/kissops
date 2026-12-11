// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"

	"github.com/zone33hq/kissops/internal/domain"
)

// ErrSelfHostedSingleOrg is GuardCreateOrg's refusal on a self-hosted
// instance that already has an org (O1: self-hosted runs one org).
var ErrSelfHostedSingleOrg = errors.New("self-hosted runs one org")

// GuardCreateOrg enforces O1 in front of the store: domain.MetaStore.CreateOrg
// itself takes no position on topology, on purpose — the storage tests, the
// Postgres RLS cross-tenant probes and the apptest fixture all create several
// orgs directly under self_hosted and must keep doing so. SaaS never refuses
// here; self-serve creation there is throttled by its own O9 quota instead.
//
// The HTTP surface this spec adds (POST /orgs) never reaches a self-hosted
// instance at all — requireSaaS in authz.go 404s it first — so today this
// only runs under direct test. It is the seam the OIDC spec's later
// CreateOrgForNewUser (Phase 1, internal/app/signup.go) is expected to call
// before minting a second org from an SSO login.
func GuardCreateOrg(ctx context.Context, meta domain.MetaStore, deployMode string) error {
	if deployMode != "self_hosted" {
		return nil
	}
	ids, err := meta.ListOrgIDs(ctx)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		return ErrSelfHostedSingleOrg
	}
	return nil
}
