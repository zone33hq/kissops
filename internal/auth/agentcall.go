// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package auth

import (
	"context"

	"github.com/zone33hq/kissops/internal/domain"
)

// agentCall is what the layers inside AgentAudit report back to it.
type agentCall struct {
	principal *domain.AgentPrincipal
	agent     *AgentRequest
	projectID domain.ProjectID
	rows      int
}

func agentCallFrom(ctx context.Context) *agentCall {
	c, _ := ctx.Value(agentCtxCall).(*agentCall)
	return c
}

// SetAgentAuditProject records which project the call read.
func SetAgentAuditProject(ctx context.Context, id domain.ProjectID) {
	if c := agentCallFrom(ctx); c != nil {
		c.projectID = id
	}
}

// SetAgentAuditRows records how many rows the call returned.
func SetAgentAuditRows(ctx context.Context, n int) {
	if c := agentCallFrom(ctx); c != nil {
		c.rows = n
	}
}
