// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import "strings"

// IsInstanceOperator reports whether the person behind email may see
// instance-wide internals: the Instance page, its Health panel and the
// support bundle.
//
// It is an extra gate on top of the owner role, never instead of it.
// Self-hosted installs are single-org (GuardCreateOrg), so the owner already
// is the operator and the answer is always yes. On SaaS an org owner is a
// customer, and instance internals are ours: only the emails in
// KISSOPS_INSTANCE_ADMINS qualify, and an unset list lets nobody in.
//
// admins is expected pre-normalised (Config.InstanceAdmins); email is
// normalised here because it comes from the session as stored.
func IsInstanceOperator(saas bool, admins []string, email string) bool {
	if !saas {
		return true
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	for _, a := range admins {
		if a == email {
			return true
		}
	}
	return false
}
