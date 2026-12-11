// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"time"
)

// AgentAuditRow is one agent_audit row: one call to /api/v1/agent/*.
type AgentAuditRow struct {
	ID              string
	OrgID           OrgID
	KeyID           AgentKeyID
	OwnerUserID     UserID
	Timestamp       time.Time
	DurationMS      int64
	Client          string
	Tool            string
	Method          string
	Route           string
	ProjectID       ProjectID
	InputJSON       string
	OutputGz        []byte
	OutputBytes     int64
	OutputTruncated bool
	OutputSHA256    string
	RowCount        int
	Status          int
	PrevHash        string
	RowHash         string
	// Privacy is the call's effective privacy mode, "pseudonymize" or "raw":
	// what the stored output holds. Empty on rows from before migration 0048.
	Privacy string
}

// Agent call outcomes: how the activity pages filter and colour a call.
const (
	AgentCallOK     = "ok"     // status below 400
	AgentCallDenied = "denied" // 401, 403, 404 or 429: the key was refused
	AgentCallError  = "error"  // any other status from 400 up
)

// AgentCallStatus classifies an agent call's HTTP status. The store's status
// filter uses the same three classes.
func AgentCallStatus(code int) string {
	switch {
	case code < 400:
		return AgentCallOK
	case code == 401, code == 403, code == 404, code == 429:
		return AgentCallDenied
	}
	return AgentCallError
}

// AgentAuditCursor is a position in an audit listing: the timestamp and id of
// the last row shown. Listings sort newest first, id breaking ties.
type AgentAuditCursor struct {
	TS time.Time
	ID string
}

// AgentAuditQuery selects audit rows for the activity pages.
type AgentAuditQuery struct {
	OrgID OrgID
	// KeyID keeps one key's calls; empty keeps every key's.
	KeyID AgentKeyID
	// ProjectIDs, when non-nil, keeps only calls whose project_id is one of
	// them: a viewer restricted to some projects never sees a call about
	// another project, or one naming none. Nil keeps every call.
	ProjectIDs []ProjectID
	// Tool keeps calls whose tool or route equals it exactly.
	Tool string
	// Status is AgentCallOK, AgentCallDenied, AgentCallError, or empty for all.
	Status string
	// Since keeps calls at or after it; zero keeps all.
	Since time.Time
	// Before continues a listing strictly after this position; zero starts
	// from the newest call.
	Before AgentAuditCursor
	// Limit caps the rows returned: default and ceiling 200.
	Limit int
}

// AgentAccessStore persists agent keys, the per-org Lens secret and the
// agent audit log.
type AgentAccessStore interface {
	CreateAgentKey(ctx context.Context, k *AgentKey) error
	GetAgentKey(ctx context.Context, orgID OrgID, id AgentKeyID) (*AgentKey, error)
	// ListAgentKeys returns the org's keys, revoked and expired included,
	// newest first. createdBy, when set, keeps one member's keys.
	ListAgentKeys(ctx context.Context, orgID OrgID, createdBy UserID) ([]AgentKey, error)
	// LookupAgentKeyByHash returns a key that is neither revoked nor expired at
	// now, with its creator's live membership, or ErrNotFound. Pre-auth.
	LookupAgentKeyByHash(ctx context.Context, hash string, now time.Time) (*AgentPrincipal, error)
	TouchAgentKey(ctx context.Context, orgID OrgID, id AgentKeyID, at time.Time) error
	RevokeAgentKey(ctx context.Context, orgID OrgID, id AgentKeyID, by UserID, reason string, at time.Time) error
	// OrgPrivacySecret returns the org's 32-byte Lens secret, creating it on
	// first use.
	OrgPrivacySecret(ctx context.Context, orgID OrgID) ([]byte, error)
	InsertAgentAudit(ctx context.Context, row *AgentAuditRow) error
	// ListAgentAudit returns a key's audit rows, newest first.
	ListAgentAudit(ctx context.Context, orgID OrgID, keyID AgentKeyID, limit int) ([]AgentAuditRow, error)
	// ListAgentAuditCalls returns the rows q selects, newest first, without
	// their output: OutputGz is always nil.
	ListAgentAuditCalls(ctx context.Context, q AgentAuditQuery) ([]AgentAuditRow, error)
	// GetAgentAuditCall returns one row of the org with its output, or
	// ErrNotFound.
	GetAgentAuditCall(ctx context.Context, orgID OrgID, id string) (*AgentAuditRow, error)
	// PruneAgentAudit deletes one org's rows older than before, in bounded
	// batches.
	PruneAgentAudit(ctx context.Context, orgID OrgID, before time.Time) (int64, error)
}
