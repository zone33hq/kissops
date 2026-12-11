// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package alerting

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"regexp"
	"syscall"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

type EscalatorMeta interface {
	ListOrgIDs(ctx context.Context) ([]domain.OrgID, error)
	ListOpenAlerts(ctx context.Context, orgID domain.OrgID) ([]domain.Alert, error)
	GetDefaultEscalationPolicy(ctx context.Context, orgID domain.OrgID) (*domain.EscalationPolicy, error)
	GetEscalationPolicy(ctx context.Context, orgID domain.OrgID, id domain.EscalationPolicyID) (*domain.EscalationPolicy, error)
	GetNotificationChannel(ctx context.Context, orgID domain.OrgID, id domain.NotificationChannelID) (*domain.NotificationChannel, error)
	// GetProject is used to look up the per-project alert snooze. Nil project
	// or missing snoozed_until means notifications fire normally.
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	// GetUserByID looks up a user by ID. Used by the escalator to resolve
	// stage.UserIDs into email addresses for delivery without persisting
	// ephemeral NotificationChannel rows.
	GetUserByID(ctx context.Context, userID domain.UserID) (*domain.User, error)
	// MarkAlertNotified is kept in the interface for safety but is no longer
	// called by the escalator. LastNotifiedAt is deprecated; use
	// AdvanceEscalationCursor + LastStageFiredAt instead.
	MarkAlertNotified(ctx context.Context, orgID domain.OrgID, id domain.AlertID, at time.Time) error
	AdvanceEscalationCursor(ctx context.Context, orgID domain.OrgID, alertID domain.AlertID, at time.Time) error
	// ResolveOnCall is invoked at fire time for every OnCallTarget on a
	// dispatched stage. Returns the user currently on duty (honouring active
	// overrides for offset 0) or nil when the rotation can't be resolved
	// (empty roster, unknown cadence, pre-anchor time).
	ResolveOnCall(ctx context.Context, orgID domain.OrgID, rotationID domain.RotationID, offset int, at time.Time) (*domain.UserID, error)
	// RecordTimeline appends the notification log entries (notified,
	// notify_failed, stage_skipped) to the alert's timeline.
	RecordTimeline(ctx context.Context, alertID domain.AlertID, orgID domain.OrgID, kind string, actor, target *domain.UserID, body string, at time.Time) error
	// GetRotation is read only for the rotation's name, so the log can say
	// which rotation an on-call page went through.
	GetRotation(ctx context.Context, orgID domain.OrgID, id domain.RotationID) (*domain.Rotation, error)
}

type Escalator struct {
	Meta      EscalatorMeta
	Notifiers *Registry
	Period    time.Duration
	BaseURL   string
}

func NewEscalator(meta EscalatorMeta, notifiers *Registry, period time.Duration, baseURL string) *Escalator {
	return &Escalator{Meta: meta, Notifiers: notifiers, Period: period, BaseURL: baseURL}
}

func (e *Escalator) Run(ctx context.Context) {
	period := e.Period
	if period <= 0 {
		period = 10 * time.Second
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

// Tick runs one escalation pass at `now`. Run calls it on a timer; tests and
// the apptest fixture call it directly so no test ever waits on a ticker.
func (e *Escalator) Tick(ctx context.Context, now time.Time) {
	// start, lastErr and orgIDs are declared up front so the deferred beat
	// below — which fires on the early return (ListOrgIDs failing) as well
	// as the normal end — can see them; a defer cannot close over variables
	// declared after it.
	start := time.Now()
	var lastErr error
	var orgIDs []domain.OrgID
	defer func() {
		selfstat.Beat("escalator", lastErr, map[string]int64{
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
		slog.Error("escalator: list orgs failed", "err", err)
		lastErr = err
		return
	}
	for _, orgID := range orgIDs {
		e.tickOrg(tenant.With(ctx, orgID), orgID, now)
	}
}

func (e *Escalator) tickOrg(ctx context.Context, orgID domain.OrgID, now time.Time) {
	alerts, err := e.Meta.ListOpenAlerts(ctx, orgID)
	if err != nil {
		slog.Error("escalator: list open alerts failed", "org", orgID, "err", err)
		return
	}

	for _, a := range alerts {
		// 1. Ack/resolve pauses escalation (preserve Phase A semantics).
		if a.Status != domain.AlertStatusOpen {
			continue
		}

		// 1b. Per-project snooze suppresses notifications (alert still
		// recorded; escalation cursor stays put until snooze expires).
		if a.ProjectID != "" {
			if proj, _ := e.Meta.GetProject(ctx, a.OrgID, a.ProjectID); proj != nil &&
				proj.SnoozedUntil != nil && proj.SnoozedUntil.After(now) {
				log.Printf("escalator: suppressed alert %s: project %s snoozed until %s",
					a.ID, a.ProjectID, proj.SnoozedUntil.Format(time.RFC3339))
				continue
			}
		}

		// 2. Resolve policy.
		// Prefer the policy baked in at open time (alert.PolicyID). If it is
		// empty (pre-extension row) or the policy was deleted, fall back to the
		// org default so in-flight alerts keep escalating.
		var policy *domain.EscalationPolicy
		var err error
		if a.PolicyID != "" {
			policy, err = e.Meta.GetEscalationPolicy(ctx, a.OrgID, a.PolicyID)
			if err != nil || policy == nil {
				slog.Warn("escalator: policy not found, alert routed to the default policy",
					"org", a.OrgID, "alert", a.ID, "policy", a.PolicyID, "err", err)
				policy, err = e.Meta.GetDefaultEscalationPolicy(ctx, a.OrgID)
			}
		} else {
			policy, err = e.Meta.GetDefaultEscalationPolicy(ctx, a.OrgID)
		}
		if err != nil || policy == nil || len(policy.Stages) == 0 {
			continue
		}

		// 3. Already past the last stage? Nothing to do (Phase C will add repeat-last-stage).
		if a.StageCursor >= len(policy.Stages) {
			continue
		}

		stage := policy.Stages[a.StageCursor]

		// 4. Has the delay elapsed since opened_at?
		threshold := a.OpenedAt.Add(time.Duration(stage.DelaySeconds) * time.Second)
		if now.Before(threshold) {
			continue
		}

		// 5. Idempotence (defense-in-depth): guard against the crash window where
		//    dispatchStage succeeded but AdvanceEscalationCursor was not yet committed.
		//    In that case cursor is still i and LastStageFiredAt records when the
		//    dispatch happened. We detect this only when cursor == 0: for cursor > 0
		//    the cursor itself is the authoritative record that the previous stages
		//    fired; LastStageFiredAt reflects the PREVIOUS stage's fire time and must
		//    not be compared against the current stage's threshold (it would
		//    incorrectly suppress the next stage).
		//    When cursor == 0 and LastStageFiredAt >= threshold, stage 0 was
		//    dispatched but the cursor write was lost — skip.
		if a.StageCursor == 0 && a.LastStageFiredAt != nil && !a.LastStageFiredAt.Before(threshold) {
			continue
		}

		// 6. Severity gate: only fire the stage's channels if the alert is at
		//    least as severe as the stage's MinSeverity. Cursor still advances
		//    on a skip so a permanently-gated stage doesn't loop forever.
		//    Lets operators wire stages like "page on-call ONLY for critical"
		//    (the cron-vs-uptime promise this codepath underwrites).
		minSev := stage.EffectiveMinSeverity()
		if domain.SeverityRank(a.Severity) < domain.SeverityRank(minSev) {
			log.Printf("escalator: skip stage %d for alert %s (severity=%s < min=%s)",
				a.StageCursor, a.ID, a.Severity, minSev)
			e.record(ctx, &a, domain.TimelineKindStageSkipped, nil,
				fmt.Sprintf("stage %d · severity %s below %s", a.StageCursor+1, a.Severity, minSev), now)
		} else {
			e.dispatchStage(ctx, &a, stage, now)
		}

		// 7. Advance the cursor (single UPDATE).
		if err := e.Meta.AdvanceEscalationCursor(ctx, a.OrgID, a.ID, now); err != nil {
			slog.Error("escalator: advance cursor failed", "org", a.OrgID, "alert", a.ID, "err", err)
		}
	}
}

// dispatchStage fires one stage's targets and records, per target, whether
// the page went out. `now` is the tick's clock, not the wall clock: on-call
// resolution is a function of time, so a caller that drives ticks at a chosen
// instant (a test, the apptest fixture) must see the person who is on duty at
// that instant, and the log entries carry the same instant.
func (e *Escalator) dispatchStage(ctx context.Context, a *domain.Alert, s domain.EscalationStage, now time.Time) {
	notif := buildNotification(a, e.BaseURL)
	stageNo := a.StageCursor + 1

	// Phase B: dispatch channel-bound targets.
	for _, cid := range s.ChannelIDs {
		ch, err := e.Meta.GetNotificationChannel(ctx, a.OrgID, cid)
		if err != nil || ch == nil {
			slog.Error("escalator: get channel failed", "org", a.OrgID, "alert", a.ID, "channel", cid, "err", err)
			e.record(ctx, a, domain.TimelineKindNotifyFailed, nil, sendLabel(stageNo, "", "")+" · channel not found", now)
			continue
		}
		label := sendLabel(stageNo, ch.Kind, ch.Name)
		if err := e.Notifiers.Send(ctx, *ch, notif); err != nil {
			slog.Error("escalator: send to channel failed", "org", a.OrgID, "alert", a.ID, "channel", cid, "err", err)
			e.record(ctx, a, domain.TimelineKindNotifyFailed, nil, label+" · "+failureReason(err), now)
			continue
		}
		e.record(ctx, a, domain.TimelineKindNotified, nil, label, now)
	}

	// Phase B Task 12: dispatch user-bound targets.
	// Each UserID is resolved to a User; the user's email becomes the recipient
	// via a stack-local synthetic channel — no DB rows are created.
	for _, uid := range s.UserIDs {
		e.deliverToUser(ctx, a, uid, notif, sendLabel(stageNo, domain.NotifyEmail, ""), now)
	}

	// On-call target dispatch: each (rotation, offset) is resolved to a
	// concrete user at fire time and then routed through the same per-user
	// email path. Rotations and overrides change live without policy edits.
	for _, t := range s.OnCallTargets {
		label := sendLabel(stageNo, domain.NotifyEmail, e.onCallName(ctx, a.OrgID, t))
		uid, err := e.Meta.ResolveOnCall(ctx, a.OrgID, t.RotationID, t.Offset, now)
		if err != nil || uid == nil {
			slog.Error("escalator: resolve on-call failed",
				"org", a.OrgID, "alert", a.ID, "rotation", t.RotationID, "offset", t.Offset, "err", err)
			e.record(ctx, a, domain.TimelineKindNotifyFailed, nil, label+" · no one on call", now)
			continue
		}
		e.deliverToUser(ctx, a, *uid, notif, label, now)
	}
}

// deliverToUser resolves a UserID to an email address and dispatches via a
// stack-local synthetic channel. Shared by the UserIDs loop and the
// OnCallTargets loop so both static and dynamic user targets follow the
// same delivery path. label is the log body for this target.
func (e *Escalator) deliverToUser(ctx context.Context, a *domain.Alert, uid domain.UserID, notif Notification, label string, now time.Time) {
	u, err := e.Meta.GetUserByID(ctx, uid)
	if err != nil || u == nil {
		slog.Error("escalator: get user failed", "org", a.OrgID, "alert", a.ID, "user", uid, "err", err)
		e.record(ctx, a, domain.TimelineKindNotifyFailed, nil, label+" · user not found", now)
		return
	}
	if u.Email == "" {
		slog.Error("escalator: user has no email", "org", a.OrgID, "alert", a.ID, "user", uid)
		e.record(ctx, a, domain.TimelineKindNotifyFailed, &uid, label+" · user has no email", now)
		return
	}
	userChannel := channelForUser(u, a.OrgID)
	notifPerUser := notif
	notifPerUser.OverrideRecipient = u.Email
	if err := e.Notifiers.Send(ctx, userChannel, notifPerUser); err != nil {
		slog.Error("escalator: send to user failed", "org", a.OrgID, "alert", a.ID, "user", uid, "err", err)
		e.record(ctx, a, domain.TimelineKindNotifyFailed, &uid, label+" · "+failureReason(err), now)
		return
	}
	e.record(ctx, a, domain.TimelineKindNotified, &uid, label, now)
}

// record appends one notification-log entry to the alert's timeline. The log
// describes delivery and never gates it: a failed write is logged and dropped.
func (e *Escalator) record(ctx context.Context, a *domain.Alert, kind string, target *domain.UserID, body string, at time.Time) {
	if err := e.Meta.RecordTimeline(ctx, a.ID, a.OrgID, kind, nil, target, body, at); err != nil {
		slog.Error("escalator: record timeline failed", "org", a.OrgID, "alert", a.ID, "kind", kind, "err", err)
	}
}

// sendLabel builds the log body for one target: "stage 2 · email · ops-team".
// It takes a kind and a display name and nothing else, so an address, a phone
// number or a URL cannot end up in it. Empty parts are left out.
func sendLabel(stageNo int, kind domain.NotificationKind, name string) string {
	s := fmt.Sprintf("stage %d", stageNo)
	if kind != "" {
		s += " · " + string(kind)
	}
	if name != "" {
		s += " · " + name
	}
	return s
}

// onCallName names an on-call target for the log: "on-call primary", with
// " +1" for the secondary slot. A rotation that no longer exists is "on-call".
func (e *Escalator) onCallName(ctx context.Context, orgID domain.OrgID, t domain.OnCallTarget) string {
	name := "on-call"
	if rot, err := e.Meta.GetRotation(ctx, orgID, t.RotationID); err == nil && rot != nil && rot.Name != "" {
		name += " " + rot.Name
	}
	if t.Offset != 0 {
		name += fmt.Sprintf(" +%d", t.Offset)
	}
	return name
}

var httpStatusRe = regexp.MustCompile(`HTTP \d{3}`)

// failureReason turns a send error into the short reason stored on the
// timeline. It is an allow-list on purpose: notifier errors quote phone
// numbers and provider response bodies, and the timeline is shown to every
// member and returned by the agent API. The full error goes to the server log.
func failureReason(err error) string {
	var nerr net.Error
	switch {
	case errors.Is(err, ErrNoNotifier):
		return "no notifier configured on this instance"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	}
	if m := httpStatusRe.FindString(err.Error()); m != "" {
		return m
	}
	return "send failed, see server log"
}

// channelForUser builds a stack-local NotificationChannel that the Email
// notifier can consume directly. It is never persisted to the database.
func channelForUser(u *domain.User, orgID domain.OrgID) domain.NotificationChannel {
	return domain.NotificationChannel{
		ID:     domain.NotificationChannelID("user:" + string(u.ID)),
		OrgID:  orgID,
		Name:   "user:" + u.Email,
		Kind:   domain.NotifyEmail,
		Config: map[string]string{"to_address": u.Email},
	}
}

// buildNotification constructs the channel-agnostic notification payload from
// an alert. OverrideRecipient is left empty here; Task 12 sets it per-user.
func buildNotification(a *domain.Alert, baseURL string) Notification {
	return Notification{
		AlertID:  a.ID,
		Severity: a.Severity,
		Title:    a.Title,
		Summary:  a.Summary,
		Link:     fmt.Sprintf("%s/alerts/%s", baseURL, a.ID),
		Project:  string(a.ProjectID),
		FiredAt:  a.LastFiredAt,
	}
}
