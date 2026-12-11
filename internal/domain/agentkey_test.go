// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var agentRoles = []string{RoleOwner, RoleAdmin, RoleResponder, RoleViewer}

func grantOf(access AgentAccess, privacy AgentPrivacy, projects ...ProjectID) AgentGrant {
	return AgentGrant{ProjectIDs: projects, Signals: []string{SignalErrors, SignalLogsApp}, Access: access, Privacy: privacy}
}

// TestEffectiveScopeRoleByGrant walks every role against every access and
// privacy combination: triage needs responder+, raw needs admin+, and both
// degrade instead of failing.
func TestEffectiveScopeRoleByGrant(t *testing.T) {
	for _, role := range agentRoles {
		for _, access := range []AgentAccess{AgentAccessRead, AgentAccessTriage} {
			for _, privacy := range []AgentPrivacy{AgentPrivacyPseudonymize, AgentPrivacyRaw} {
				key := AgentKey{Grant: grantOf(access, privacy, "p_a", "p_b")}
				got := EffectiveScope(key, MemberRights{Role: role}, AgentPolicyAllowAll)

				wantAccess := AgentAccessRead
				if access == AgentAccessTriage && RoleRank(role) >= RoleRank(RoleResponder) {
					wantAccess = AgentAccessTriage
				}
				wantPrivacy := AgentPrivacyPseudonymize
				if privacy == AgentPrivacyRaw && RoleRank(role) >= RoleRank(RoleAdmin) {
					wantPrivacy = AgentPrivacyRaw
				}
				if got.Access != wantAccess || got.Privacy != wantPrivacy {
					t.Errorf("role=%s grant=%s/%s: got %s/%s, want %s/%s",
						role, access, privacy, got.Access, got.Privacy, wantAccess, wantPrivacy)
				}
				if !slices.Equal(got.ProjectIDs, []ProjectID{"p_a", "p_b"}) {
					t.Errorf("role=%s: projects = %v, want the whole grant for an unscoped member", role, got.ProjectIDs)
				}
				if got.CanTriage() != (wantAccess == AgentAccessTriage) {
					t.Errorf("role=%s: CanTriage = %v", role, got.CanTriage())
				}
			}
		}
	}
}

func TestEffectiveScopeProjectsAndSignals(t *testing.T) {
	key := AgentKey{Grant: grantOf(AgentAccessRead, AgentPrivacyRaw, "p_a", "p_b")}
	restricted := EffectiveScope(key, MemberRights{Role: RoleResponder, ProjectIDs: []ProjectID{"p_a", "p_c"}}, AgentPolicyAllowAll)
	if !slices.Equal(restricted.ProjectIDs, []ProjectID{"p_a"}) {
		t.Errorf("restricted creator: projects = %v, want [p_a]", restricted.ProjectIDs)
	}
	if !restricted.Allows(SignalErrors, "p_a") || restricted.Allows(SignalErrors, "p_b") || restricted.Allows(SignalAlerts, "p_a") {
		t.Errorf("Allows does not match scope %+v", restricted)
	}
	if got := restricted.LogCategories(); !slices.Equal(got, []string{"app"}) {
		t.Errorf("LogCategories = %v, want [app]", got)
	}
	none := EffectiveScope(key, MemberRights{Role: RoleViewer, ProjectIDs: []ProjectID{"p_z"}}, AgentPolicyAllowAll)
	if len(none.ProjectIDs) != 0 {
		t.Errorf("disjoint scope: projects = %v, want none", none.ProjectIDs)
	}
	unknown := EffectiveScope(key, MemberRights{Role: "superuser"}, AgentPolicyAllowAll)
	if len(unknown.ProjectIDs) != 0 || len(unknown.Signals) != 0 || unknown.Privacy != AgentPrivacyPseudonymize {
		t.Errorf("unknown role: scope = %+v, want empty and pseudonymized", unknown)
	}
}

// TestGrantAllowedRoleByGrant is the creation-time twin of the table above:
// a grant the creator could not use is refused, not silently degraded.
func TestGrantAllowedRoleByGrant(t *testing.T) {
	for _, role := range agentRoles {
		for _, access := range []AgentAccess{AgentAccessRead, AgentAccessTriage} {
			for _, privacy := range []AgentPrivacy{AgentPrivacyPseudonymize, AgentPrivacyRaw} {
				err := GrantAllowed(MemberRights{Role: role}, grantOf(access, privacy, "p_a"))
				want := !(access == AgentAccessTriage && RoleRank(role) < RoleRank(RoleResponder)) &&
					!(privacy == AgentPrivacyRaw && RoleRank(role) < RoleRank(RoleAdmin))
				if (err == nil) != want {
					t.Errorf("role=%s grant=%s/%s: err = %v, want allowed=%v", role, access, privacy, err, want)
				}
				if err != nil && !errors.Is(err, ErrAgentGrant) {
					t.Errorf("role=%s: error %v does not wrap ErrAgentGrant", role, err)
				}
			}
		}
	}
}

func TestGrantAllowedRejects(t *testing.T) {
	scoped := MemberRights{Role: RoleResponder, ProjectIDs: []ProjectID{"p_a"}}
	cases := map[string]struct {
		member MemberRights
		grant  AgentGrant
	}{
		"project not visible": {scoped, grantOf(AgentAccessRead, AgentPrivacyPseudonymize, "p_a", "p_b")},
		"no projects":         {MemberRights{Role: RoleOwner}, grantOf(AgentAccessRead, AgentPrivacyPseudonymize)},
		"propose is reserved": {MemberRights{Role: RoleOwner}, grantOf(AgentAccessPropose, AgentPrivacyPseudonymize, "p_a")},
		"unknown signal":      {MemberRights{Role: RoleOwner}, AgentGrant{ProjectIDs: []ProjectID{"p_a"}, Signals: []string{"logs:other"}, Access: AgentAccessRead, Privacy: AgentPrivacyPseudonymize}},
		"no signals":          {MemberRights{Role: RoleOwner}, AgentGrant{ProjectIDs: []ProjectID{"p_a"}, Access: AgentAccessRead, Privacy: AgentPrivacyPseudonymize}},
		"unknown privacy":     {MemberRights{Role: RoleOwner}, grantOf(AgentAccessRead, "anonymize", "p_a")},
		"no membership":       {MemberRights{}, grantOf(AgentAccessRead, AgentPrivacyPseudonymize, "p_a")},
	}
	for name, c := range cases {
		if err := GrantAllowed(c.member, c.grant); !errors.Is(err, ErrAgentGrant) {
			t.Errorf("%s: err = %v, want ErrAgentGrant", name, err)
		}
	}
	if err := GrantAllowed(scoped, grantOf(AgentAccessTriage, AgentPrivacyPseudonymize, "p_a")); err != nil {
		t.Errorf("scoped responder, visible project, triage: %v", err)
	}
}

func TestNewAgentKey(t *testing.T) {
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	g := grantOf(AgentAccessRead, AgentPrivacyPseudonymize, "p_a")
	k, plaintext, err := NewAgentKey("org_1", "u_1", " ci-shop ", g, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plaintext, "kagt_") || len(plaintext) != len("kagt_")+32 {
		t.Errorf("plaintext %q: want kagt_ + 32 characters", plaintext)
	}
	if k.Hash != HashAPIKey(plaintext) || k.Prefix != plaintext[:13] || !strings.HasPrefix(string(k.ID), "agk_") {
		t.Errorf("key fields do not match the token: %+v", k)
	}
	if k.Name != "ci-shop" || k.OrgID != "org_1" || k.CreatedBy != "u_1" {
		t.Errorf("key identity: %+v", k)
	}
	if !k.ExpiresAt.Equal(now.Add(30 * 24 * time.Hour)) {
		t.Errorf("ExpiresAt = %v", k.ExpiresAt)
	}
	for _, days := range []int{0, 1, 14, 366} {
		if _, _, err := NewAgentKey("org_1", "u_1", "x", g, days, now); !errors.Is(err, ErrAgentGrant) {
			t.Errorf("days=%d: err = %v, want ErrAgentGrant", days, err)
		}
	}
	if _, _, err := NewAgentKey("org_1", "u_1", "x", grantOf(AgentAccessPropose, AgentPrivacyPseudonymize, "p_a"), 7, now); !errors.Is(err, ErrAgentGrant) {
		t.Errorf("propose: err = %v, want ErrAgentGrant", err)
	}
	if _, _, err := NewAgentKey("org_1", "u_1", "  ", g, 7, now); !errors.Is(err, ErrAgentGrant) {
		t.Errorf("blank name: err = %v, want ErrAgentGrant", err)
	}
}

// TestNewAgentKeyRejectsControlCharacters guards against a name like
// "a\x1b]0;pwn\x07\nFAKE\tROW" landing raw in an admin's terminal via
// `kissops-cli agent-key list` (forged rows, ANSI tricks).
func TestNewAgentKeyRejectsControlCharacters(t *testing.T) {
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	g := grantOf(AgentAccessRead, AgentPrivacyPseudonymize, "p_a")
	for _, name := range []string{
		"a\x1b]0;pwn\x07\nFAKE\tROW",
		"line\nbreak",
		"tab\ttab",
		"bell\x07",
		"del\x7f",
	} {
		if _, _, err := NewAgentKey("org_1", "u_1", name, g, 30, now); !errors.Is(err, ErrAgentGrant) {
			t.Errorf("name %q: err = %v, want ErrAgentGrant", name, err)
		}
	}
}

func TestRoleRank(t *testing.T) {
	if !(RoleRank(RoleOwner) > RoleRank(RoleAdmin) && RoleRank(RoleAdmin) > RoleRank(RoleResponder) &&
		RoleRank(RoleResponder) > RoleRank(RoleViewer) && RoleRank(RoleViewer) > RoleRank("typo")) {
		t.Fatal("RoleRank order is wrong")
	}
}

func TestAgentKeyStatus(t *testing.T) {
	now := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	revoked := now.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		key  AgentKey
		want string
	}{
		{"live", AgentKey{ExpiresAt: now.Add(time.Minute)}, AgentKeyActive},
		{"at its expiry", AgentKey{ExpiresAt: now}, AgentKeyExpired},
		{"revoked before expiry", AgentKey{ExpiresAt: now.Add(time.Hour), RevokedAt: &revoked}, AgentKeyRevoked},
		{"revoked and expired", AgentKey{ExpiresAt: now.Add(-time.Minute), RevokedAt: &revoked}, AgentKeyRevoked},
	} {
		if got := tc.key.Status(now); got != tc.want {
			t.Errorf("%s: Status = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAgentScopeReduced(t *testing.T) {
	grant := AgentGrant{ProjectIDs: []ProjectID{"p_a", "p_b"}, Signals: []string{SignalErrors}, Access: AgentAccessTriage, Privacy: AgentPrivacyRaw}
	key := AgentKey{Grant: grant}
	for _, tc := range []struct {
		name    string
		creator MemberRights
		want    bool
	}{
		{"owner keeps everything", MemberRights{Role: RoleOwner}, false},
		{"admin restricted to one project", MemberRights{Role: RoleAdmin, ProjectIDs: []ProjectID{"p_a"}}, true},
		{"responder loses raw", MemberRights{Role: RoleResponder}, true},
		{"viewer loses triage and raw", MemberRights{Role: RoleViewer}, true},
		{"no membership", MemberRights{}, true},
	} {
		if got := EffectiveScope(key, tc.creator, AgentPolicyAllowAll).Reduced(grant); got != tc.want {
			t.Errorf("%s: Reduced = %v, want %v", tc.name, got, tc.want)
		}
	}
	read := AgentGrant{ProjectIDs: []ProjectID{"p_a"}, Signals: []string{SignalErrors}, Access: AgentAccessRead, Privacy: AgentPrivacyPseudonymize}
	if EffectiveScope(AgentKey{Grant: read}, MemberRights{Role: RoleViewer}, AgentPolicyAllowAll).Reduced(read) {
		t.Error("a viewer's read, pseudonymized key is not reduced")
	}
}
