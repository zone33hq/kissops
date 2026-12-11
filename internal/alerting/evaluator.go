// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

const staleAfter = 24 * time.Hour

type AlertMeta interface {
	OpenAlert(ctx context.Context, a *domain.Alert) (*domain.OpenAlertResult, error)
	ListOpenAlerts(ctx context.Context, orgID domain.OrgID) ([]domain.Alert, error)
	LookupOpenAlertByDedup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string) (*domain.Alert, error)
	ResolveAlertByDedupKey(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, dedupKey string, at time.Time, reason string) error
	ListOrgIDs(ctx context.Context) ([]domain.OrgID, error)
	ResolvePolicyForOpen(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, routingKeyID *domain.RoutingKeyID) (domain.EscalationPolicyID, error)
	GetDefaultEscalationPolicy(ctx context.Context, orgID domain.OrgID) (*domain.EscalationPolicy, error)
	RecordTimeline(ctx context.Context, alertID domain.AlertID, orgID domain.OrgID, kind string, actor, target *domain.UserID, body string, at time.Time) error
}

type Evaluator struct {
	Meta     AlertMeta
	Triggers *TriggerDeps
	Period   time.Duration

	// IDGen produces new alert IDs. Defaults to a 16-byte base64-URL random.
	IDGen func() string
}

func NewEvaluator(meta AlertMeta, triggers *TriggerDeps, period time.Duration) *Evaluator {
	return &Evaluator{Meta: meta, Triggers: triggers, Period: period}
}

func (e *Evaluator) Run(ctx context.Context) {
	period := e.Period
	if period <= 0 {
		period = 30 * time.Second
	}
	// First tick 15s after boot.
	first := time.NewTimer(15 * time.Second)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
		e.Tick(ctx, time.Now().UTC())
	}
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.Tick(ctx, time.Now().UTC())
		}
	}
}

// Tick runs one evaluation pass at `now`. Run calls it on a timer; tests and
// the apptest fixture call it directly so no test ever waits on a ticker.
func (e *Evaluator) Tick(ctx context.Context, now time.Time) {
	// start, lastErr and orgIDs are declared up front so the deferred beat
	// below — which fires on the early return (ListOrgIDs failing) as well
	// as the normal end — can see them; a defer cannot close over variables
	// declared after it.
	start := time.Now()
	var lastErr error
	var orgIDs []domain.OrgID
	defer func() {
		selfstat.Beat("evaluator", lastErr, map[string]int64{
			"duration_ms": time.Since(start).Milliseconds(),
			"orgs":        int64(len(orgIDs)),
			"period_ms":   e.Period.Milliseconds(),
		})
	}()

	// Unscoped by design — instance-wide: the fan-out driver has no tenant of
	// its own; it is what decides which tenants there are to fan out to.
	var err error
	orgIDs, err = e.Meta.ListOrgIDs(tenant.AsSystem(ctx))
	if err != nil {
		slog.Error("evaluator: list orgs failed", "err", err)
		lastErr = err
		return
	}
	for _, orgID := range orgIDs {
		// One iteration, one tenant: bind the storage scope here rather than
		// inside tickOrg, so every read and write below — triggers, alert
		// opens, timeline entries — is covered by the same binding.
		e.tickOrg(tenant.With(ctx, orgID), orgID, now)
	}
}

func (e *Evaluator) tickOrg(ctx context.Context, orgID domain.OrgID, now time.Time) {
	// 1) For each trigger, collect firings keyed by project and dedup_key, the
	//    way the store dedups an alert. Most trigger keys embed an id unique to
	//    their project; an error group's key is a hash of the event, which two
	//    projects can share, and each project's firing is its own alert.
	type firingKey struct {
		project  domain.ProjectID
		dedupKey string
	}
	firing := map[firingKey]TriggerFiring{}
	for _, trig := range AllTriggers() {
		for _, f := range trig(ctx, e.Triggers, orgID, now) {
			firing[firingKey{f.ProjectID, f.DedupKey}] = f
		}
	}

	// 2) Open or bump each firing.
	for _, f := range firing {
		// Resolve escalation policy. Most triggers leave f.RoutingKey nil, in
		// which case ResolvePolicyForOpen falls through to project → org
		// default. The per-group error-threshold trigger sets f.RoutingKey so
		// the user-chosen key (and its policy override) takes precedence.
		policyID, err := e.Meta.ResolvePolicyForOpen(ctx, orgID, f.ProjectID, f.RoutingKey)
		if err != nil {
			// See the same guard in ingest/alerts.go: a cancelled or timed-out
			// lookup tells us nothing about the policy, so falling back to the
			// org default would page whoever it names. Skip the alert; the
			// trigger re-fires on the next tick.
			if isContextErr(err) {
				slog.Warn("evaluator: policy lookup unavailable, alert skipped rather than misrouted",
					"org", orgID, "project", f.ProjectID, "dedup_key", f.DedupKey, "err", err)
				continue
			}
			slog.Warn("evaluator: policy lookup failed, alert routed to the default policy",
				"org", orgID, "project", f.ProjectID, "err", err)
			defPolicy, defErr := e.Meta.GetDefaultEscalationPolicy(ctx, orgID)
			if defErr != nil || defPolicy == nil {
				slog.Warn("evaluator: no default policy configured, alert skipped", "org", orgID, "dedup_key", f.DedupKey)
				continue
			}
			policyID = defPolicy.ID
		}
		alert := &domain.Alert{
			ID:          domain.AlertID("al_" + e.id()),
			OrgID:       orgID,
			ProjectID:   f.ProjectID,
			Source:      domain.AlertSourceTrigger,
			TriggerKind: f.TriggerKind,
			Severity:    f.Severity,
			Title:       f.Title,
			Summary:     f.Summary,
			DedupKey:    f.DedupKey,
			Payload:     f.Payload,
			OpenedAt:    now,
			LastFiredAt: now,
			PolicyID:    policyID,
			MonitorID:   f.MonitorID,
		}
		res, err := e.Meta.OpenAlert(ctx, alert)
		if err != nil {
			slog.Error("evaluator: open alert failed", "org", orgID, "project", alert.ProjectID, "alert", alert.ID, "err", err)
			continue
		}
		// Emit 'fired' ONLY on fresh open. Dedup bumps skip the timeline.
		if res != nil && res.Opened && res.Alert != nil {
			_ = e.Meta.RecordTimeline(ctx, res.Alert.ID, orgID, domain.TimelineKindFired, nil, nil, "", now)
		}
	}

	// 3) Auto-resolve: open trigger-sourced alerts whose project and dedup key
	//    are no longer in `firing` AND whose source is "trigger".
	opens, err := e.Meta.ListOpenAlerts(ctx, orgID)
	if err != nil {
		slog.Error("evaluator: list open alerts failed", "org", orgID, "err", err)
		return
	}
	for _, a := range opens {
		if a.Source != domain.AlertSourceTrigger {
			continue // external alerts never auto-resolve
		}
		// (a) Stale sweep: last_fired_at older than 24h → stale.
		if now.Sub(a.LastFiredAt) > staleAfter {
			if err := e.Meta.ResolveAlertByDedupKey(ctx, orgID, a.ProjectID, a.DedupKey, now, "stale"); err == nil {
				_ = e.Meta.RecordTimeline(ctx, a.ID, orgID, domain.TimelineKindResolved, nil, nil, "stale", now)
			}
			continue
		}
		// (b) Condition cleared.
		if _, stillFiring := firing[firingKey{a.ProjectID, a.DedupKey}]; !stillFiring {
			if err := e.Meta.ResolveAlertByDedupKey(ctx, orgID, a.ProjectID, a.DedupKey, now, "cleared"); err == nil {
				_ = e.Meta.RecordTimeline(ctx, a.ID, orgID, domain.TimelineKindResolved, nil, nil, "cleared", now)
			}
		}
	}
}

func (e *Evaluator) id() string {
	if e.IDGen != nil {
		return e.IDGen()
	}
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
