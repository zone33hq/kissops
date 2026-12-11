// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/firehose"
	"github.com/zone33hq/kissops/internal/metrics"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// ProjectFlagLookup reads per-project feature flags.
type ProjectFlagLookup interface {
	AccessDropStatic(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (bool, error)
}

// LogsHandler handles POST /v1/logs/{category} for the three log categories:
// app, access, audit.
type LogsHandler struct {
	tokens TokenLookup
	flags  ProjectFlagLookup
	bus    domain.EventBus
	fh     *firehose.Buffers
	metr   *metrics.Registry
}

// NewLogsHandler constructs a LogsHandler.
func NewLogsHandler(tokens TokenLookup, flags ProjectFlagLookup, bus domain.EventBus, fh *firehose.Buffers, reg *metrics.Registry) *LogsHandler {
	return &LogsHandler{tokens: tokens, flags: flags, bus: bus, fh: fh, metr: reg}
}

// staticAssetRe matches URLs or raw log lines that reference static assets.
var staticAssetRe = regexp.MustCompile(`\.(css|js|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp)(\?|$|\s)`)

type logsRequest struct {
	Events []struct {
		TS     string `json:"ts"`
		Level  string `json:"level"`
		Source string `json:"source"`
		Raw    any    `json:"raw"` // accept string OR object
	} `json:"events"`
}

// ServeHTTP handles POST /v1/logs/{category}.
func (h *LogsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	category := strings.ToLower(r.PathValue("category"))
	if category != "app" && category != "access" && category != "audit" {
		http.NotFound(w, r)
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
	var req logsRequest
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}

	dropStatic := false
	if category == "access" {
		dropStatic, _ = h.flags.AccessDropStatic(r.Context(), tok.OrgID, tok.ProjectID)
	}

	now := time.Now().UTC()
	batch := make([]domain.LogEvent, 0, len(req.Events))
	projectKey := string(tok.ProjectID)

	for _, e := range req.Events {
		ts, perr := time.Parse(time.RFC3339Nano, e.TS)
		if perr != nil {
			ts = now
		}
		// Shield before anything else sees the line: the live tail (including
		// dropped rows), the bus, the store and the archive.
		raw := privacy.ShieldRaw(encodeRaw(e.Raw))
		h.metr.Inc(projectKey, category, metrics.OutcomeReceived)

		if dropStatic && staticAssetRe.MatchString(string(raw)) {
			h.metr.Inc(projectKey, category, metrics.OutcomeDropped)
			h.fh.Push(projectKey, firehose.Event{
				Timestamp: ts.UTC(),
				Category:  category,
				Outcome:   "dropped",
				Level:     strings.ToLower(e.Level),
				Source:    e.Source,
				Raw:       raw,
				Reason:    "static asset",
			})
			continue
		}

		ev := domain.LogEvent{
			OrgID:     tok.OrgID,
			ProjectID: tok.ProjectID,
			Category:  category,
			Timestamp: ts.UTC(),
			Level:     strings.ToLower(e.Level),
			Source:    e.Source,
			Raw:       raw,
		}
		batch = append(batch, ev)
		h.metr.Inc(projectKey, category, metrics.OutcomeRouted)
		h.fh.Push(projectKey, firehose.Event{
			Timestamp: ev.Timestamp,
			Category:  category,
			Outcome:   "routed",
			Level:     ev.Level,
			Source:    ev.Source,
			Raw:       ev.Raw,
		})
	}

	if len(batch) > 0 {
		if err := h.bus.PublishLogs(r.Context(), batch); err != nil && !errors.Is(err, domain.ErrNotImplemented) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

// encodeRaw normalises the `raw` field: strings pass through, objects
// re-serialize to compact JSON.
func encodeRaw(v any) []byte {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return []byte(x)
	default:
		b, _ := json.Marshal(x)
		return b
	}
}

// extractToken accepts "Authorization: Bearer <t>", "X-Sentry-Auth: Sentry
// sentry_key=<t>", or HTTP Basic auth with the token as the username. The
// Basic-auth form is what makes curl "${KISSOPS_DSN%/*}/v1/ping/<name>" work:
// curl turns a DSN's "token@host" userinfo into a Basic Authorization header
// with the token as the username and no password.
func extractToken(r *http.Request) string {
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(a, "Bearer "))
	}
	if a := r.Header.Get("X-Sentry-Auth"); a != "" {
		for _, kv := range strings.Split(strings.TrimPrefix(a, "Sentry "), ",") {
			parts := strings.SplitN(strings.TrimSpace(kv), "=", 2)
			if len(parts) == 2 && parts[0] == "sentry_key" {
				return parts[1]
			}
		}
	}
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		return u
	}
	return ""
}
