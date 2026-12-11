// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import "testing"

// Agent keys are personal (D8): every member reaches /settings/agents, while
// the rest of /settings/ stays owner/admin only.
func TestDeniedOrgSurfaceLetsEveryMemberReachAgents(t *testing.T) {
	for _, tc := range []struct {
		path            string
		scoped, manager bool
		want            bool
	}{
		{"/settings/agents", false, false, false},
		{"/settings/agents/new", true, false, false},
		{"/settings/agents/agk_1/activity", false, false, false},
		{"/settings/agentsx", false, false, true},
		{"/settings/retention", false, false, true},
		{"/settings/apikeys", true, false, true},
		{"/settings/retention", false, true, false},
		{"/usage", false, false, true},
	} {
		if got := deniedOrgSurface(tc.path, tc.scoped, tc.manager); got != tc.want {
			t.Errorf("deniedOrgSurface(%q, scoped=%v, manager=%v) = %v, want %v", tc.path, tc.scoped, tc.manager, got, tc.want)
		}
	}
}
