// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type RoutingMeta interface {
	LookupRoutingKey(ctx context.Context, token string) (*domain.RoutingKey, error)
	LookupIngestToken(ctx context.Context, token string) (*domain.IngestToken, error)
	OpenAlert(ctx context.Context, a *domain.Alert) (*domain.OpenAlertResult, error)
	LookupOpenAlertByDedup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string) (*domain.Alert, error)
	ResolveAlertByDedupKey(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string, at time.Time, reason string) error
	ResolvePolicyForOpen(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, routingKeyID *domain.RoutingKeyID) (domain.EscalationPolicyID, error)
	GetDefaultEscalationPolicy(ctx context.Context, orgID domain.OrgID) (*domain.EscalationPolicy, error)
	RecordTimeline(ctx context.Context, alertID domain.AlertID, orgID domain.OrgID, kind string, actor, target *domain.UserID, body string, at time.Time) error
}

type AlertsHandler struct {
	meta RoutingMeta
}

func NewAlertsHandler(meta RoutingMeta) *AlertsHandler {
	return &AlertsHandler{meta: meta}
}

type alertEvent struct {
	EventAction string         `json:"event_action"` // "trigger" (default) | "resolve"
	DedupKey    string         `json:"dedup_key"`
	Title       string         `json:"title"`
	Summary     string         `json:"summary"`
	Severity    string         `json:"severity"`
	Payload     map[string]any `json:"payload"`
}

func (h *AlertsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := extractToken(r)
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}

	// Two ways in, one "one secret" surface: a routing key (minted per
	// project, overrides its escalation policy) or, for the KISSOPS_DSN
	// ingest token that errors/logs/backups/pings already accept, the
	// project's own policy. rkID stays nil for the ingest-token path — that
	// is what tells ResolvePolicyForOpen there is no per-key override.
	//
	// Dispatch is by lookup result, not by a "rk_" string prefix: ingest
	// tokens are randID(24)+randID(24) base64url, whose alphabet contains
	// r, k and _, so roughly 1 in 262,144 minted ingest tokens start with
	// "rk_" by pure chance. A prefix check would permanently 401 those —
	// deterministic, on the paging path. Trying the routing-key lookup
	// first and falling through only on "not found" also keeps working for
	// any legacy routing key minted before an "rk_" prefix convention
	// existed.
	var orgID domain.OrgID
	var projectID domain.ProjectID
	var rkID *domain.RoutingKeyID

	key, keyErr := h.meta.LookupRoutingKey(r.Context(), token)
	switch {
	case keyErr == nil && key != nil:
		// A real routing key — revoked or not, never fall through to the
		// ingest-token lookup. Falling through on revocation would let a
		// deliberately-revoked key's token route around the revocation if
		// it (by chance, or by a future ID scheme) also happened to satisfy
		// LookupIngestToken.
		if key.RevokedAt != nil {
			http.Error(w, "invalid routing key", http.StatusUnauthorized)
			return
		}
		orgID, projectID = key.OrgID, key.ProjectID
		id := key.ID
		rkID = &id
	case keyErr != nil && !errors.Is(keyErr, domain.ErrNotFound):
		// A real store error on the auth lookup (not "no such key"): refuse
		// outright rather than trying a second lookup on the strength of an
		// unknown-good token. This mirrors the handler's pre-existing
		// behaviour of 401ing any LookupRoutingKey error — deliberately not
		// the isContextErr distinction used below for ResolvePolicyForOpen,
		// since a failed *auth* lookup has no default to safely fall back
		// to (there is nothing yet to route to a default policy).
		http.Error(w, "invalid routing key", http.StatusUnauthorized)
		return
	default:
		// Not a routing key (ErrNotFound, or no error but no key): try the
		// ingest token path.
		tok, tokErr := h.meta.LookupIngestToken(r.Context(), token)
		if tokErr != nil || tok == nil || tok.RevokedAt != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		if !requireServerToken(w, tok) {
			return
		}
		orgID, projectID = tok.OrgID, tok.ProjectID
	}

	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), orgID)
	r = r.WithContext(ctx)

	body, err := readBody(r)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	var ev alertEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if ev.DedupKey == "" {
		http.Error(w, "missing dedup_key", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	if strings.EqualFold(ev.EventAction, "resolve") {
		// Lookup-then-resolve so we can emit a timeline event with the
		// concrete alert_id. Race window between lookup and resolve is
		// acceptable for an external clear (worst case: a re-fire between
		// the two writes is logged as a normal new open). Both are scoped to
		// the credential's project: another project's alert of the same
		// dedup_key is not this caller's to resolve.
		existing, _ := h.meta.LookupOpenAlertByDedup(r.Context(), orgID, projectID, ev.DedupKey)
		if err := h.meta.ResolveAlertByDedupKey(r.Context(), orgID, projectID, ev.DedupKey, now, "external"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if existing != nil {
			_ = h.meta.RecordTimeline(r.Context(), existing.ID, orgID, domain.TimelineKindResolved, nil, nil, "external", now)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	sev := normalizeSeverity(ev.Severity)
	title := privacy.ShieldString(ev.Title)
	if title == "" {
		title = "(no title)"
	}
	payload, _ := json.Marshal(privacy.ShieldMap(ev.Payload))

	// Resolve escalation policy: routing_key → project → org default. rkID is
	// nil for the ingest-token path, which is exactly what routes those
	// alerts to the project (or org) policy instead of a per-key override.
	policyID, err := h.meta.ResolvePolicyForOpen(r.Context(), orgID, projectID, rkID)
	if err != nil {
		// A context error means the lookup never produced an answer: the
		// request was cancelled or timed out, which is what a long-running
		// prune used to cause daily. Falling back to the org default here
		// would route the alert to whoever the default policy pages — that is
		// how the wrong person gets woken at 3am, silently. Refuse instead and
		// let the client retry; losing an alert loudly beats misrouting it.
		//
		// A non-context error is the honest "no policy for this key" case and
		// keeps the original fallback.
		if isContextErr(err) {
			slog.Warn("ingest/alerts: policy lookup unavailable, refusing the default policy",
				"org", orgID, "project", projectID, "routing_key", rkLogValue(rkID), "err", err)
			http.Error(w, "policy lookup unavailable, retry", http.StatusServiceUnavailable)
			return
		}
		slog.Warn("ingest/alerts: policy lookup failed, alert routed to the default policy",
			"org", orgID, "project", projectID, "routing_key", rkLogValue(rkID), "err", err)
		defPolicy, defErr := h.meta.GetDefaultEscalationPolicy(r.Context(), orgID)
		if defErr != nil || defPolicy == nil {
			http.Error(w, "no escalation policy configured for org", http.StatusInternalServerError)
			return
		}
		policyID = defPolicy.ID
	}

	alert := &domain.Alert{
		ID:          domain.AlertID("al_" + randAlertID()),
		OrgID:       orgID,
		ProjectID:   projectID,
		Source:      domain.AlertSourceIngest,
		Severity:    sev,
		Title:       title,
		Summary:     privacy.ShieldString(ev.Summary),
		DedupKey:    ev.DedupKey,
		Payload:     payload,
		OpenedAt:    now,
		LastFiredAt: now,
		PolicyID:    policyID,
	}
	res, err := h.meta.OpenAlert(r.Context(), alert)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Emit 'fired' ONLY on fresh open. Dedup bumps (Opened==false) deliberately
	// skip the timeline; fired_count on the alert row already conveys "this
	// fired N times" to the human, and a row-per-bump would blow up the
	// timeline for noisy alerts (4000+ bumps observed in demo data).
	if res != nil && res.Opened && res.Alert != nil {
		_ = h.meta.RecordTimeline(r.Context(), res.Alert.ID, orgID, domain.TimelineKindFired, nil, nil, "", now)
	}
	w.WriteHeader(http.StatusAccepted)
}

func normalizeSeverity(s string) domain.AlertSeverity {
	switch strings.ToLower(s) {
	case "info":
		return domain.SeverityInfo
	case "warning", "warn":
		return domain.SeverityWarning
	case "critical", "fatal":
		return domain.SeverityCritical
	default:
		return domain.SeverityError
	}
}

// rkLogValue renders a possibly-nil routing key id for a log line ("-" when
// the alert came in on an ingest token rather than a routing key). A bare
// %s on the pointer would print its address, not the underlying string.
func rkLogValue(id *domain.RoutingKeyID) string {
	if id == nil {
		return "-"
	}
	return string(*id)
}

func randAlertID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// isContextErr reports whether err means the caller went away (cancelled or
// timed out) rather than telling us anything about the data. Kept local to
// each package: three lines duplicated beats a shared util package.
func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
