// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

const (
	maxDeploySnooze  = 30 * time.Minute
	maxDeployRelease = 200 // runes
	maxDeployBody    = 4096
)

// DeployStore is the narrow storage interface DeployHandler writes through.
type DeployStore interface {
	RecordDeploy(ctx context.Context, d *domain.Deploy) error
	ExtendProjectSnooze(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, until time.Time) error
}

// DeployHandler implements POST /v1/deploys: a CI step announces a deploy
// with the project's ingest token (Bearer or Basic, as the cron ping does),
// optionally naming the release and holding the project's notifications for
// a short while (snooze, at most 30m, never shortening an existing snooze).
type DeployHandler struct {
	tokens TokenLookup
	store  DeployStore
}

func NewDeployHandler(tokens TokenLookup, store DeployStore) *DeployHandler {
	return &DeployHandler{tokens: tokens, store: store}
}

func (h *DeployHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	if err != nil || tok == nil || tok.RevokedAt != nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	if !requireServerToken(w, tok) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxDeployBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "request too large or malformed", http.StatusBadRequest)
		return
	}

	// Validate everything before the first write: a bad snooze records nothing.
	var snooze time.Duration
	if s := r.FormValue("snooze"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			http.Error(w, "snooze must be a duration such as 5m", http.StatusBadRequest)
			return
		}
		if d <= 0 || d > maxDeploySnooze {
			http.Error(w, "snooze must be greater than 0 and at most 30m", http.StatusBadRequest)
			return
		}
		snooze = d
	}
	release := cleanRelease(r.FormValue("release"))

	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), tok.OrgID)

	now := time.Now().UTC()
	d := &domain.Deploy{OrgID: tok.OrgID, ProjectID: tok.ProjectID, Release: release, DeployedAt: now}
	if err := h.store.RecordDeploy(ctx, d); err != nil {
		slog.Error("ingest/deploys: record deploy failed", "org", tok.OrgID, "project", tok.ProjectID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if snooze > 0 {
		if err := h.store.ExtendProjectSnooze(ctx, tok.OrgID, tok.ProjectID, now.Add(snooze)); err != nil {
			slog.Error("ingest/deploys: extend snooze failed", "org", tok.OrgID, "project", tok.ProjectID, "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	log.Printf("ingest/deploys: project=%s release=%q snooze=%s", tok.ProjectID, release, snooze)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// cleanRelease trims, drops control characters (the value lands in timelines
// and logs) and cuts to maxDeployRelease runes.
func cleanRelease(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	s = strings.TrimSpace(s)
	if rs := []rune(s); len(rs) > maxDeployRelease {
		s = string(rs[:maxDeployRelease])
	}
	return s
}
