// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// MonitorLookup is a narrow interface for resolving a ping token to its monitor.
type MonitorLookup interface {
	LookupPingMonitorByToken(ctx context.Context, token string) (*domain.PingMonitor, error)
}

// PingHandler implements GET|HEAD|POST /ping/{token}.
type PingHandler struct {
	monitors MonitorLookup
	bus      domain.EventBus
}

func NewPingHandler(monitors MonitorLookup, bus domain.EventBus) *PingHandler {
	return &PingHandler{monitors: monitors, bus: bus}
}

func (h *PingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := r.PathValue("token")
	mon, err := h.monitors.LookupPingMonitorByToken(r.Context(), token)
	if err != nil || mon == nil {
		http.NotFound(w, r)
		return
	}
	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), mon.OrgID)
	r = r.WithContext(ctx)
	publishPing(w, r, h.bus, mon.OrgID, mon.ID)
}

// ProjectMonitorLister is a narrow interface for listing a project's ping
// monitors — how PingByNameHandler resolves a cron job's name to its id.
type ProjectMonitorLister interface {
	ListPingMonitorsForProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.PingMonitor, error)
}

// PingByNameHandler implements GET|HEAD|POST /v1/ping/{name}: the "one
// secret" variant of PingHandler. Instead of a per-monitor URL token, it
// authenticates with the project's ingest token (the same one used for
// errors, logs and backup reports) via extractToken — Bearer or, for a bare
// `curl "${KISSOPS_DSN%/*}/v1/ping/<name>"`, HTTP Basic auth — and resolves
// the monitor by name within that token's project.
type PingByNameHandler struct {
	tokens   TokenLookup
	monitors ProjectMonitorLister
	bus      domain.EventBus
}

func NewPingByNameHandler(tokens TokenLookup, monitors ProjectMonitorLister, bus domain.EventBus) *PingByNameHandler {
	return &PingByNameHandler{tokens: tokens, monitors: monitors, bus: bus}
}

func (h *PingByNameHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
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
	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), tok.OrgID)
	r = r.WithContext(ctx)

	name := r.PathValue("name")
	mons, err := h.monitors.ListPingMonitorsForProject(r.Context(), tok.OrgID, tok.ProjectID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// Only "cron" monitors are reachable by name — uptime monitors are driven
	// by KissOPS's own probes, not pinged from outside. On a duplicate name
	// (a rename left the old one behind, or a create race) the oldest wins:
	// deterministic regardless of what order storage returns rows in.
	var match *domain.PingMonitor
	for i := range mons {
		m := &mons[i]
		if m.Kind != "cron" || m.Name != name {
			continue
		}
		if match == nil || m.CreatedAt.Before(match.CreatedAt) {
			match = m
		}
	}
	if match == nil {
		http.NotFound(w, r)
		return
	}
	publishPing(w, r, h.bus, tok.OrgID, match.ID)
}

// publishPing is the publish tail shared by PingHandler and
// PingByNameHandler once each has resolved (orgID, monitorID) from its own
// token: read the status/duration_ms query params, build the PingEvent, and
// answer 200 "ok" (or 500 on a publish failure).
func publishPing(w http.ResponseWriter, r *http.Request, bus domain.EventBus, orgID domain.OrgID, monitorID domain.PingMonitorID) {
	status := "ok"
	if s := r.URL.Query().Get("status"); s != "" {
		status = s
	}
	var duration int64
	if d := r.URL.Query().Get("duration_ms"); d != "" {
		duration, _ = strconv.ParseInt(d, 10, 64)
	}
	ev := &domain.PingEvent{
		OrgID: orgID, MonitorID: monitorID,
		Timestamp: time.Now().UTC(), Status: status,
		DurationMS: duration, SourceIP: clientIP(r),
	}
	if err := bus.PublishPing(r.Context(), ev); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func clientIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		return v
	}
	return r.RemoteAddr
}
