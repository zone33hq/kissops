// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// BackupScheduleHandler accepts POST /v1/backup/schedule — a token-authed
// JSON sibling of the HTML form at POST /backups/schedules. Same upsert
// semantics; lets headless integrations (sidecars, CI, IaC) declare the
// expected cadence for a backup source without a session cookie.
//
// Required because the HTML form handler reads ActiveOrgFromContext (i.e.
// logged-in admin) and a sidecar can't drive that without baking credentials
// into the container.
type BackupScheduleHandler struct {
	tokens  TokenLookup
	backups domain.BackupStore
}

func NewBackupScheduleHandler(tokens TokenLookup, backups domain.BackupStore) *BackupScheduleHandler {
	return &BackupScheduleHandler{tokens: tokens, backups: backups}
}

// scheduleRequest is the on-the-wire shape. seconds (not Go Duration strings)
// so callers in any language can build it without parsing "1h30m".
type scheduleRequest struct {
	Source               string `json:"source"`
	ExpectedEverySeconds int64  `json:"expected_every_seconds"`
	GraceWindowSeconds   int64  `json:"grace_window_seconds"`
}

func (h *BackupScheduleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := extractToken(r)
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	tok, err := h.tokens.LookupIngestToken(r.Context(), token)
	if err != nil || tok == nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	if !requireServerToken(w, tok) {
		return
	}
	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), tok.OrgID)
	r = r.WithContext(ctx)
	body, err := readBody(r)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	var req scheduleRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.Source = strings.TrimSpace(req.Source)
	if req.Source == "" {
		http.Error(w, "source required", http.StatusBadRequest)
		return
	}
	if req.ExpectedEverySeconds <= 0 {
		http.Error(w, "expected_every_seconds must be > 0", http.StatusBadRequest)
		return
	}
	// Mirror the HTML form's default: 1h grace when caller omits / sends ≤ 0.
	// Matches internal/web/handlers/backups.go:103-106.
	grace := req.GraceWindowSeconds
	if grace < 0 {
		grace = 3600
	}
	sc := &domain.BackupSchedule{
		OrgID:         tok.OrgID,
		ProjectID:     tok.ProjectID,
		Source:        req.Source,
		ExpectedEvery: time.Duration(req.ExpectedEverySeconds) * time.Second,
		GraceWindow:   time.Duration(grace) * time.Second,
	}
	if err := h.backups.UpsertSchedule(r.Context(), sc); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"source":                 sc.Source,
		"expected_every_seconds": int64(sc.ExpectedEvery / time.Second),
		"grace_window_seconds":   int64(sc.GraceWindow / time.Second),
	})
}
