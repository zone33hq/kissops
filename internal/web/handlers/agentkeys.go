// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// agentKeyListGrace is how long a revoked or expired key stays on the list:
// the longest agent audit retention, so its Activity link lasts as long as
// its calls can.
const agentKeyListGrace = 30 * 24 * time.Hour

// AgentKeysMeta is what managing agent keys needs from the meta store, for
// the JSON API and the Settings → Agents pages alike.
type AgentKeysMeta interface {
	ChromeMetaStore
	ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error)
	GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error)
	CreateAgentKey(ctx context.Context, k *domain.AgentKey) error
	GetAgentKey(ctx context.Context, orgID domain.OrgID, id domain.AgentKeyID) (*domain.AgentKey, error)
	ListAgentKeys(ctx context.Context, orgID domain.OrgID, createdBy domain.UserID) ([]domain.AgentKey, error)
	RevokeAgentKey(ctx context.Context, orgID domain.OrgID, id domain.AgentKeyID, by domain.UserID, reason string, at time.Time) error
}

// agentViewer is the signed-in member managing agent keys, with the rights
// D8 caps their keys by.
type agentViewer struct {
	OrgID  domain.OrgID
	UserID domain.UserID
	Email  string
	Role   string
	// Manager is an owner or admin: they see and revoke every key and read
	// every key's audit log.
	Manager bool
	// Visible is what ChromeMiddleware lets this member see now; Restricted
	// says it is a subset of the org's projects.
	Visible    []domain.Project
	Restricted bool
}

// agentViewerFrom reads the viewer from a session request that went through
// ChromeMiddleware. ok is false without an active org, a user, or a
// membership in that org.
func agentViewerFrom(r *http.Request) (agentViewer, bool) {
	ctx := r.Context()
	orgID, okOrg := auth.ActiveOrgFromContext(ctx)
	uid, okUser := auth.UserFromContext(ctx)
	if !okOrg || !okUser {
		return agentViewer{}, false
	}
	email, _ := auth.UserEmailFromContext(ctx)
	v := agentViewer{OrgID: orgID, UserID: uid, Email: email,
		Visible: VisibleProjectsFromContext(ctx), Restricted: IsScopedFromContext(ctx)}
	ms, _ := auth.MembershipsFromContext(ctx)
	for _, m := range ms {
		if m.OrgID == orgID && m.UserID == uid {
			v.Role = m.Role
		}
	}
	v.Manager = domain.IsOrgManager(v.Role)
	return v, v.Role != ""
}

// rights are the viewer's current rights, as domain.GrantAllowed checks them.
func (v agentViewer) rights() domain.MemberRights {
	r := domain.MemberRights{Role: v.Role}
	if v.Restricted {
		r.ProjectIDs = projectIDsOf(v.Visible)
	}
	return r
}

// agentKeyRequest is a key to create, from the JSON API or the form.
type agentKeyRequest struct {
	Name     string   `json:"name"`
	Projects []string `json:"projects"` // slugs or ids
	Signals  []string `json:"signals"`
	Access   string   `json:"access"`  // read (default) or triage
	Privacy  string   `json:"privacy"` // pseudonymize (default) or raw
	Days     int      `json:"days"`
}

// mintAgentKey creates req's key for v. Projects resolve among the projects v
// can see, so a hidden project, another org's project and a nonexistent one
// are the same unknown project; domain.GrantAllowed then applies D8. Every
// refusal wraps domain.ErrAgentGrant (see agentGrantMessage); any other error
// is the store's.
func mintAgentKey(ctx context.Context, meta AgentKeysMeta, v agentViewer, req agentKeyRequest, now time.Time) (*domain.AgentKey, string, error) {
	var ids []domain.ProjectID
	for _, ref := range req.Projects {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		i := slices.IndexFunc(v.Visible, func(p domain.Project) bool { return string(p.ID) == ref || p.Slug == ref })
		if i < 0 {
			return nil, "", fmt.Errorf("%w: unknown project %q", domain.ErrAgentGrant, ref)
		}
		if !slices.Contains(ids, v.Visible[i].ID) {
			ids = append(ids, v.Visible[i].ID)
		}
	}
	for _, s := range req.Signals {
		if !slices.Contains(domain.AgentSignals, s) {
			return nil, "", fmt.Errorf("%w: unknown signal %q", domain.ErrAgentGrant, s)
		}
	}
	var signals []string // in domain.AgentSignals order, without duplicates
	for _, s := range domain.AgentSignals {
		if slices.Contains(req.Signals, s) {
			signals = append(signals, s)
		}
	}
	g := domain.AgentGrant{
		ProjectIDs: ids,
		Signals:    signals,
		Access:     domain.AgentAccess(cmp.Or(req.Access, string(domain.AgentAccessRead))),
		Privacy:    domain.AgentPrivacy(cmp.Or(req.Privacy, string(domain.AgentPrivacyPseudonymize))),
	}
	if err := domain.GrantAllowed(v.rights(), g); err != nil {
		return nil, "", err
	}
	k, token, err := domain.NewAgentKey(v.OrgID, v.UserID, req.Name, g, req.Days, now)
	if err != nil {
		return nil, "", err
	}
	if err := meta.CreateAgentKey(ctx, k); err != nil {
		return nil, "", fmt.Errorf("create agent key: %w", err)
	}
	return k, token, nil
}

// agentGrantMessage is a refusal's reason without the sentinel's prefix, e.g.
// "raw needs admin or above".
func agentGrantMessage(err error) string {
	return strings.TrimPrefix(err.Error(), domain.ErrAgentGrant.Error()+": ")
}

// agentKeyRow is one key as the list page and the JSON API show it.
type agentKeyRow struct {
	Key   domain.AgentKey
	Owner string // the creator's email
	// Projects are the slugs of the granted projects the viewer can see;
	// Hidden counts the others.
	Projects []string
	Hidden   int
	Status   string // domain.AgentKeyActive, AgentKeyExpired or AgentKeyRevoked
	// Reduced: the key's effective scope is narrower than its grant today.
	Reduced   bool
	CanRevoke bool
}

// listAgentKeys returns the keys v may see, newest first: their own, or every
// key in the org for an owner or admin. A revoked or expired key stays listed
// for agentKeyListGrace.
func listAgentKeys(ctx context.Context, meta AgentKeysMeta, v agentViewer, now time.Time) ([]agentKeyRow, error) {
	owner := v.UserID
	if v.Manager {
		owner = ""
	}
	keys, err := meta.ListAgentKeys(ctx, v.OrgID, owner)
	if err != nil {
		return nil, err
	}
	members, err := meta.ListMembershipsForOrg(ctx, v.OrgID)
	if err != nil {
		return nil, err
	}
	roles := map[domain.UserID]string{}
	for _, m := range members {
		roles[m.UserID] = m.Role
	}
	slugs := slugsByID(v.Visible)
	emails := map[domain.UserID]string{}
	scopes := map[domain.UserID][]domain.ProjectID{}
	out := []agentKeyRow{}
	for _, k := range keys {
		status := k.Status(now)
		if status != domain.AgentKeyActive && now.Sub(agentKeyEnded(k)) > agentKeyListGrace {
			continue
		}
		if _, ok := emails[k.CreatedBy]; !ok {
			emails[k.CreatedBy] = string(k.CreatedBy)
			if u, err := meta.GetUserByID(ctx, k.CreatedBy); err == nil {
				emails[k.CreatedBy] = u.Email
			}
		}
		row := agentKeyRow{Key: k, Owner: emails[k.CreatedBy], Status: status,
			CanRevoke: status == domain.AgentKeyActive && (v.Manager || k.CreatedBy == v.UserID)}
		for _, p := range k.Grant.ProjectIDs {
			if slug, ok := slugs[p]; ok {
				row.Projects = append(row.Projects, slug)
			} else {
				row.Hidden++
			}
		}
		if status == domain.AgentKeyActive {
			scope, ok := scopes[k.CreatedBy]
			if !ok {
				if scope, err = meta.GetMemberProjectScope(ctx, v.OrgID, k.CreatedBy); err != nil {
					return nil, err
				}
				scopes[k.CreatedBy] = scope
			}
			creator := domain.MemberRights{Role: roles[k.CreatedBy], ProjectIDs: scope}
			// v1 has no org agent policy (D10); an enterprise policy narrows here too.
			row.Reduced = domain.EffectiveScope(k, creator, domain.AgentPolicyAllowAll).Reduced(k.Grant)
		}
		out = append(out, row)
	}
	return out, nil
}

// agentKeyEnded is when a key stopped working: its revocation, else its expiry.
func agentKeyEnded(k domain.AgentKey) time.Time {
	if k.RevokedAt != nil {
		return *k.RevokedAt
	}
	return k.ExpiresAt
}

// revokeAgentKey revokes id for v, who must own the key or be an owner or
// admin. It reads the key first: any other caller gets domain.ErrNotFound,
// the answer for a key that does not exist. Revoking a revoked key changes
// nothing.
func revokeAgentKey(ctx context.Context, meta AgentKeysMeta, v agentViewer, id domain.AgentKeyID, now time.Time) error {
	k, err := meta.GetAgentKey(ctx, v.OrgID, id)
	if err != nil {
		return err
	}
	if !v.Manager && k.CreatedBy != v.UserID {
		return domain.ErrNotFound
	}
	return meta.RevokeAgentKey(ctx, v.OrgID, id, v.UserID, domain.AgentRevokeManual, now)
}
