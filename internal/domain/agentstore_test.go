// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "testing"

func TestAgentCallStatus(t *testing.T) {
	for code, want := range map[int]string{
		200: AgentCallOK, 204: AgentCallOK, 302: AgentCallOK,
		401: AgentCallDenied, 403: AgentCallDenied, 404: AgentCallDenied, 429: AgentCallDenied,
		400: AgentCallError, 405: AgentCallError, 500: AgentCallError,
	} {
		if got := AgentCallStatus(code); got != want {
			t.Errorf("AgentCallStatus(%d) = %q, want %q", code, got, want)
		}
	}
}
