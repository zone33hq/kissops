// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

type Org struct {
	ID        OrgID
	Name      string
	Plan      string // "self_hosted" | "saas_starter" | "saas_pro" | "saas_agency"
	CreatedAt time.Time
}

// The four org roles. They were bare strings scattered across handlers and
// stores until per-project scope needed one authoritative answer to "may this
// member run the org?".
const (
	RoleOwner     = "owner"
	RoleAdmin     = "admin"
	RoleResponder = "responder"
	RoleViewer    = "viewer"
)

type Membership struct {
	OrgID    OrgID
	UserID   UserID
	Role     string // one of Role* above
	JoinedAt time.Time
	Source   string // "invitation" | "domain_claim_prompt" | "sso" | "self_hosted_bootstrap" | "manual" | "api_key"
}

// MembershipSourceCreated marks a membership created by O8's self-serve
// "New organization" flow — distinct from "invitation", "sso" and
// "self_hosted_bootstrap" in data and in the admin audit.
const MembershipSourceCreated = "created"

// OrgMembership is one of a user's org memberships, joined to the org's own
// name. The switcher, /api/v1/auth/me, and the session middleware's
// deterministic fallback all read this — and only this — for ordering
// ("joined_at" then "name"), so there is exactly one order to reason about.
type OrgMembership struct {
	OrgID    OrgID
	Name     string
	Role     string
	JoinedAt time.Time
}

// RoleRank orders the four org roles: owner 3, admin 2, responder 1, viewer
// 0. A higher rank may do everything a lower one may. An unknown role ranks
// -1, below viewer, so a typo denies.
func RoleRank(role string) int {
	switch role {
	case RoleOwner:
		return 3
	case RoleAdmin:
		return 2
	case RoleResponder:
		return 1
	case RoleViewer:
		return 0
	}
	return -1
}

// IsOrgManager reports whether a role administers the org: sees org-wide
// configuration, manages members, and is never restricted to a subset of
// projects.
func IsOrgManager(role string) bool {
	return role == RoleOwner || role == RoleAdmin
}

// CanManageOrg reports whether the user holds an owner/admin membership in the
// org. The single definition behind every org-level gate — members, org
// settings, the usage page, and the debug pages.
func CanManageOrg(ms []Membership, orgID OrgID, userID UserID) bool {
	for _, m := range ms {
		if m.OrgID == orgID && m.UserID == userID {
			return IsOrgManager(m.Role)
		}
	}
	return false
}

// IsOrgOwner reports whether the user holds the owner membership in the org.
//
// Narrower than CanManageOrg on purpose: a handful of surfaces are owner-only
// rather than owner-or-admin (internal/app/authz.go is the authority on
// which), and the nav needs to be able to tell them apart. Offering an admin
// a link that answers 403 teaches them the UI is broken, which is worse than
// not offering it.
func IsOrgOwner(ms []Membership, orgID OrgID, userID UserID) bool {
	for _, m := range ms {
		if m.OrgID == orgID && m.UserID == userID {
			return m.Role == RoleOwner
		}
	}
	return false
}

type InvitationID string

type Invitation struct {
	ID         InvitationID
	OrgID      OrgID
	Email      string
	Role       string
	Token      string
	InvitedBy  UserID
	CreatedAt  time.Time
	ExpiresAt  time.Time
	AcceptedAt *time.Time
	AcceptedBy *UserID
	RevokedAt  *time.Time
}

type MagicLink struct {
	Token      string
	Email      string
	UserID     *UserID // nil if email is not yet a user
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
}
