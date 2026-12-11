// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

import (
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// AgentKey is a minted agent key: its id and the plaintext token.
type AgentKey struct {
	ID    domain.AgentKeyID
	Token string
}

// MintAgentKey mints a 30-day agent key for uid in org with grant, checked
// against uid's current rights with domain.GrantAllowed exactly as the P3
// create form will. It fails the test on any error.
func (a *App) MintAgentKey(org domain.OrgID, uid domain.UserID, name string, g domain.AgentGrant) AgentKey {
	a.T.Helper()
	k, err := a.MintAgentKeyErr(org, uid, name, g, time.Time{})
	if err != nil {
		a.T.Fatalf("apptest: MintAgentKey: %v", err)
	}
	return k
}

// MintAgentKeyErr is MintAgentKey returning the error, for journeys that
// expect a refusal. A non-zero expiresAt overrides the 30-day expiry after
// validation, so a journey can mint a key that is already expired.
func (a *App) MintAgentKeyErr(org domain.OrgID, uid domain.UserID, name string, g domain.AgentGrant, expiresAt time.Time) (AgentKey, error) {
	ms, err := a.C.Meta.ListMembershipsForUser(a.Ctx(), uid)
	if err != nil {
		return AgentKey{}, err
	}
	rights := domain.MemberRights{}
	for _, m := range ms {
		if m.OrgID == org {
			rights.Role = m.Role
		}
	}
	if rights.ProjectIDs, err = a.C.Meta.GetMemberProjectScope(a.OrgCtx(org), org, uid); err != nil {
		return AgentKey{}, err
	}
	if err := domain.GrantAllowed(rights, g); err != nil {
		return AgentKey{}, err
	}
	k, plaintext, err := domain.NewAgentKey(org, uid, name, g, 30, time.Now())
	if err != nil {
		return AgentKey{}, err
	}
	if !expiresAt.IsZero() {
		k.ExpiresAt = expiresAt
	}
	if err := a.C.Meta.CreateAgentKey(a.OrgCtx(org), k); err != nil {
		return AgentKey{}, fmt.Errorf("CreateAgentKey: %w", err)
	}
	return AgentKey{ID: k.ID, Token: plaintext}, nil
}

// SetMemberRole changes uid's role in org in place. The product has no
// role-change path yet (members are invited with a role, or removed, and
// removal revokes agent keys), so journeys that demote a key's owner use
// this.
func (a *App) SetMemberRole(org domain.OrgID, uid domain.UserID, role string) {
	a.T.Helper()
	if _, err := a.C.Stores.DB.SQL().ExecContext(a.OrgCtx(org),
		`UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?`,
		role, string(org), string(uid)); err != nil {
		a.T.Fatalf("apptest: SetMemberRole: %v", err)
	}
}

// Bearer returns a Session that sends "Authorization: Bearer token" and no
// cookie: an agent key or a kops_ API key.
func (a *App) Bearer(token string) *Session {
	return &Session{app: a, bearer: token}
}
