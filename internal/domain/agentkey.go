// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// AgentKeyID identifies an agent key ("agk_…").
type AgentKeyID string

// AgentAccess is what an agent key may do. Read is the default; triage adds
// notes, ack, resolve and group status (P5). Propose is reserved for the
// enterprise spec and refused at creation in v1.
type AgentAccess string

// The access levels.
const (
	AgentAccessRead    AgentAccess = "read"
	AgentAccessTriage  AgentAccess = "triage"
	AgentAccessPropose AgentAccess = "propose"
)

// AgentPrivacy says whether Lens pseudonymizes a key's responses.
type AgentPrivacy string

// The privacy modes.
const (
	AgentPrivacyPseudonymize AgentPrivacy = "pseudonymize"
	AgentPrivacyRaw          AgentPrivacy = "raw"
)

// The signals an agent key can be granted.
const (
	SignalErrors     = "errors"
	SignalAlerts     = "alerts"
	SignalMonitors   = "monitors"
	SignalHosts      = "hosts"
	SignalLogsApp    = "logs:app"
	SignalLogsAccess = "logs:access"
	SignalLogsAudit  = "logs:audit"
)

// AgentSignals lists every grantable signal, in display order.
var AgentSignals = []string{SignalErrors, SignalAlerts, SignalMonitors, SignalHosts, SignalLogsApp, SignalLogsAccess, SignalLogsAudit}

// AgentKeyExpiryDays are the only lifetimes a key may be minted with.
var AgentKeyExpiryDays = []int{7, 30, 90, 365}

// Revoke reasons stored in agent_keys.revoke_reason.
const (
	AgentRevokeManual        = "manual"
	AgentRevokeMemberRemoved = "member_removed"
)

// ErrAgentGrant is wrapped by every grant validation failure.
var ErrAgentGrant = errors.New("agent key grant not allowed")

// AgentGrant is what a key was created with. It never grows after creation;
// what the key can do on a given request is EffectiveScope of it.
type AgentGrant struct {
	ProjectIDs []ProjectID
	Signals    []string
	Access     AgentAccess
	Privacy    AgentPrivacy
}

// AgentKey is a personal, expiring bearer credential for /api/v1/agent/*.
// Only the SHA-256 hash of the plaintext ("kagt_…") is stored.
type AgentKey struct {
	ID           AgentKeyID
	OrgID        OrgID
	Name         string
	Prefix       string
	Hash         string
	Grant        AgentGrant
	CreatedBy    UserID
	CreatedAt    time.Time
	ExpiresAt    time.Time
	LastUsedAt   *time.Time
	RevokedAt    *time.Time
	RevokedBy    *UserID
	RevokeReason string
}

// MemberRights is what the key's creator can currently see: their role in
// the org and their membership_projects rows (empty means every project).
type MemberRights struct {
	Role       string
	ProjectIDs []ProjectID
}

// AgentPrincipal is an authenticated key with its creator's live rights.
type AgentPrincipal struct {
	Key          AgentKey
	Creator      MemberRights
	CreatorEmail string
}

// AgentPolicy is the org-level cap on agent keys. v1 has no org setting, so
// the zero value, AgentPolicyAllowAll, restricts nothing. The enterprise org
// policy (E1), sensitive projects (E5) and the D10 switch add fields here.
type AgentPolicy struct{}

// AgentPolicyAllowAll is the v1 policy.
var AgentPolicyAllowAll = AgentPolicy{}

// AgentScope is what a key may do on this request.
type AgentScope struct {
	ProjectIDs []ProjectID
	Signals    []string
	Access     AgentAccess
	Privacy    AgentPrivacy
}

// HasProject reports whether id is in scope.
func (s AgentScope) HasProject(id ProjectID) bool { return slices.Contains(s.ProjectIDs, id) }

// HasSignal reports whether signal is in scope.
func (s AgentScope) HasSignal(signal string) bool { return slices.Contains(s.Signals, signal) }

// Allows reports whether the key may read signal in project id.
func (s AgentScope) Allows(signal string, id ProjectID) bool {
	return s.HasSignal(signal) && s.HasProject(id)
}

// CanTriage reports whether the key may write triage actions.
func (s AgentScope) CanTriage() bool { return s.Access == AgentAccessTriage }

// LogCategories returns the log categories in scope ("app", "access",
// "audit"), in AgentSignals order.
func (s AgentScope) LogCategories() []string {
	var out []string
	for _, sig := range AgentSignals {
		if cat, ok := strings.CutPrefix(sig, "logs:"); ok && s.HasSignal(sig) {
			out = append(out, cat)
		}
	}
	return out
}

// EffectiveScope is the key's grant intersected with its creator's current
// rights and the org policy. It is recomputed on every request, so a
// demotion or a project restriction shrinks the key on its next call.
//
//   - Projects: the grant's list, cut to the creator's membership_projects
//     when they have any (owners and admins never do).
//   - Triage survives only if the creator is responder or above; raw
//     survives only if the creator is admin or above, and otherwise degrades
//     to pseudonymize.
//   - An unknown role gets an empty scope.
func EffectiveScope(key AgentKey, creator MemberRights, _ AgentPolicy) AgentScope {
	rank := RoleRank(creator.Role)
	if rank < 0 {
		return AgentScope{Access: AgentAccessRead, Privacy: AgentPrivacyPseudonymize}
	}
	s := AgentScope{
		Signals: slices.Clone(key.Grant.Signals),
		Access:  AgentAccessRead,
		Privacy: AgentPrivacyPseudonymize,
	}
	for _, p := range key.Grant.ProjectIDs {
		if len(creator.ProjectIDs) == 0 || slices.Contains(creator.ProjectIDs, p) {
			s.ProjectIDs = append(s.ProjectIDs, p)
		}
	}
	if key.Grant.Access == AgentAccessTriage && rank >= RoleRank(RoleResponder) {
		s.Access = AgentAccessTriage
	}
	if key.Grant.Privacy == AgentPrivacyRaw && rank >= RoleRank(RoleAdmin) {
		s.Privacy = AgentPrivacyRaw
	}
	return s
}

// ValidateAgentGrant checks a grant's shape: at least one project, known
// signals, read or triage access, a known privacy mode.
func ValidateAgentGrant(g AgentGrant) error {
	if len(g.ProjectIDs) == 0 {
		return fmt.Errorf("%w: at least one project is required", ErrAgentGrant)
	}
	if len(g.Signals) == 0 {
		return fmt.Errorf("%w: at least one signal is required", ErrAgentGrant)
	}
	for _, s := range g.Signals {
		if !slices.Contains(AgentSignals, s) {
			return fmt.Errorf("%w: unknown signal %q", ErrAgentGrant, s)
		}
	}
	switch g.Access {
	case AgentAccessRead, AgentAccessTriage:
	case AgentAccessPropose:
		return fmt.Errorf("%w: access %q is reserved", ErrAgentGrant, g.Access)
	default:
		return fmt.Errorf("%w: unknown access %q", ErrAgentGrant, g.Access)
	}
	switch g.Privacy {
	case AgentPrivacyPseudonymize, AgentPrivacyRaw:
	default:
		return fmt.Errorf("%w: unknown privacy %q", ErrAgentGrant, g.Privacy)
	}
	return nil
}

// GrantAllowed checks a grant against the member creating it: triage needs
// responder or above, raw needs admin or above, and every project must be
// one the member can see. It does not check that the projects exist; the
// caller resolves them in the org first.
func GrantAllowed(member MemberRights, g AgentGrant) error {
	if err := ValidateAgentGrant(g); err != nil {
		return err
	}
	rank := RoleRank(member.Role)
	if rank < 0 {
		return fmt.Errorf("%w: no membership", ErrAgentGrant)
	}
	if g.Access == AgentAccessTriage && rank < RoleRank(RoleResponder) {
		return fmt.Errorf("%w: triage needs responder or above", ErrAgentGrant)
	}
	if g.Privacy == AgentPrivacyRaw && rank < RoleRank(RoleAdmin) {
		return fmt.Errorf("%w: raw needs admin or above", ErrAgentGrant)
	}
	if len(member.ProjectIDs) > 0 {
		for _, p := range g.ProjectIDs {
			if !slices.Contains(member.ProjectIDs, p) {
				return fmt.Errorf("%w: project %s is not visible to you", ErrAgentGrant, p)
			}
		}
	}
	return nil
}

// NewAgentKey builds an unsaved key and its plaintext token, shown once. The
// token is "kagt_" + 24 random bytes in base64url (32 characters), the shape
// Shield recognises.
func NewAgentKey(orgID OrgID, createdBy UserID, name string, g AgentGrant, days int, now time.Time) (*AgentKey, string, error) {
	if err := ValidateAgentGrant(g); err != nil {
		return nil, "", err
	}
	if !slices.Contains(AgentKeyExpiryDays, days) {
		return nil, "", fmt.Errorf("%w: expiry must be 7, 30, 90 or 365 days", ErrAgentGrant)
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, "", fmt.Errorf("%w: name must be 1 to 100 characters", ErrAgentGrant)
	}
	if hasControlRune(name) {
		return nil, "", fmt.Errorf("%w: name must not contain control characters", ErrAgentGrant)
	}
	plaintext := "kagt_" + randomToken(24)
	now = now.UTC()
	return &AgentKey{
		ID:        AgentKeyID("agk_" + randomToken(12)),
		OrgID:     orgID,
		Name:      name,
		Prefix:    plaintext[:13],
		Hash:      HashAPIKey(plaintext),
		Grant:     g,
		CreatedBy: createdBy,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour),
	}, plaintext, nil
}

// hasControlRune reports whether name contains a Unicode control character
// (an escape sequence, a stray newline or tab, DEL, ...). A name that
// reaches an admin's terminal via `kissops-cli agent-key list` is untrusted
// input from whoever created the key, so it is rejected outright rather than
// sanitised.
func hasControlRune(name string) bool {
	for _, r := range name {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Key states, as the key list shows them.
const (
	AgentKeyActive  = "active"
	AgentKeyExpired = "expired"
	AgentKeyRevoked = "revoked"
)

// Status reports whether k is active, expired or revoked at now. Revoked wins
// over expired. A key is expired from its ExpiresAt on, as
// LookupAgentKeyByHash has it.
func (k AgentKey) Status(now time.Time) string {
	switch {
	case k.RevokedAt != nil:
		return AgentKeyRevoked
	case !now.Before(k.ExpiresAt):
		return AgentKeyExpired
	}
	return AgentKeyActive
}

// Reduced reports whether s, a key's effective scope, is narrower than g, the
// grant it was created with: a project or a signal dropped, triage degraded to
// read, or raw degraded to pseudonymize. The key list shows it as a hint.
func (s AgentScope) Reduced(g AgentGrant) bool {
	return len(s.ProjectIDs) < len(g.ProjectIDs) || len(s.Signals) < len(g.Signals) ||
		s.Access != g.Access || s.Privacy != g.Privacy
}
