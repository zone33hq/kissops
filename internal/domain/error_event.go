// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "time"

type StackFrame struct {
	Function    string
	Module      string
	Filename    string
	AbsPath     string
	Lineno      int
	Colno       int
	ContextLine string
	PreContext  []string
	PostContext []string
	InApp       bool
	// Vars is a Sentry-format map of local variable name → captured value.
	// Values can be any JSON-serializable type (string, number, bool, list, dict),
	// matching how Sentry SDKs serialize Python/JS/Go locals.
	Vars map[string]any
}

type ErrorEvent struct {
	ID          string // event-level UUID for idempotency
	OrgID       OrgID
	ProjectID   ProjectID
	GroupKey    string // SHA256 hex of normalized payload, set by Hasher before persistence
	Timestamp   time.Time
	Level       string
	Platform    string
	Message     string
	ExcType     string
	ExcValue    string
	StackTrace  []StackFrame
	Tags        map[string]string
	Extra       map[string]any
	Request     *RequestContext
	User        *UserContext
	Breadcrumbs []Breadcrumb
	Release     string
	Environment string
	ServerName  string
	// MessageTemplate is the format string behind Message when the SDK sent
	// one (logentry.message, or the object form of message). Its ids are
	// already placeholders, so grouping prefers it over Message.
	MessageTemplate string
	// Logger is the SDK-side logger name. It stands in for the culprit when a
	// message-only event has no frames.
	Logger string
}

type ErrorGroup struct {
	OrgID     OrgID
	ProjectID ProjectID
	GroupKey  string
	Title     string
	// Culprit is the topmost in-app stack frame, "file in function". What
	// tells two groups apart when they share a normalized title.
	Culprit string
	// Platform is "javascript" for browser and mobile SDKs; empty on rows
	// older than 0045.
	Platform     string
	FirstSeen    time.Time
	LastSeen     time.Time
	EventCount   int64
	Status       string // "open" | "resolved" | "muted"
	AssigneeUser *UserID
	// SnoozedUntil hides an open group from the default list until this time
	// passes. The group still ingests events; only the noise is suppressed.
	SnoozedUntil *time.Time
	// IssueURL is a free-form ticket URL (Linear/Jira/…) pasted by the responder.
	// We never read it back as anything but text — no two-way sync.
	IssueURL string
	// Per-group escalation rule. All three fields move together: either all set
	// (active rule) or all nil/empty (no rule). AlertRoutingKeyID == nil falls
	// through to the project's default routing key/policy.
	AlertThreshold     *int
	AlertWindowMinutes *int
	AlertRoutingKeyID  *RoutingKeyID
}

// ErrorTimelineKind enumerates the entry kinds in error_group_timeline.
// Strings that already exist in alert_timeline are reused verbatim so the
// detail-page template can share a single switch.
const (
	ErrorTimelineKindAssigned    = "assigned"
	ErrorTimelineKindUnassigned  = "unassigned"
	ErrorTimelineKindSnoozed     = "snoozed"
	ErrorTimelineKindUnsnoozed   = "unsnoozed"
	ErrorTimelineKindMuted       = "muted"
	ErrorTimelineKindUnmuted     = "unmuted"
	ErrorTimelineKindLinkSet     = "link_set"
	ErrorTimelineKindLinkCleared = "link_cleared"
	ErrorTimelineKindRuleSet     = "rule_set"
	ErrorTimelineKindRuleCleared = "rule_cleared"
	ErrorTimelineKindResolved    = "resolved"
	ErrorTimelineKindReopened    = "reopened"
)

// ErrorGroupTimelineEntry is one row from error_group_timeline. System events
// (rare on errors — almost everything is user-initiated) have ActorID == nil.
// Body carries kind-specific text: URL for link_set, duration ("1h") for
// snoozed, "T=10 W=5m" for rule_set, ResolvedReason for resolved.
type ErrorGroupTimelineEntry struct {
	ID        string
	OrgID     OrgID
	ProjectID ProjectID
	GroupKey  string
	Kind      string
	ActorID   *UserID
	TargetID  *UserID
	Body      string
	CreatedAt time.Time
}

// GroupRegression flags a group whose timing makes it worth surfacing
// independently of its raw event count. NEW = first appearance in the last 7d.
// RESURFACED = older group that was silent for ≥48h and then fired again. The
// distinction matters because RESURFACED almost always means a deployment
// regression (the bug was fixed, then a new release reintroduced it), while
// NEW is just "this is a fresh failure mode."
type GroupRegression string

const (
	RegressionNone       GroupRegression = ""
	RegressionNew        GroupRegression = "new"
	RegressionResurfaced GroupRegression = "resurfaced"
)

// ClassifyRegression returns the appropriate badge for a group given a 7-day
// horizon. priorEventAt is the most recent event timestamp older than
// quietWindow ago (zero time if no such event exists) — the handler queries
// this from the store and passes it in so this classification stays a pure,
// trivially testable function. quietWindow is the gap we require before a
// re-firing group counts as resurfaced; 48h is the empirical default (long
// enough to clear most fix-deploy-verify cycles, short enough to catch
// same-week regressions). now is passed explicitly for testability.
//
// Rules (first match wins):
//
//   - NEW: group's first_seen is within the last 7 days.
//   - RESURFACED: group's first_seen is older than 7 days, last_seen is
//     within quietWindow (fired recently), AND priorEventAt is older than
//     (now − quietWindow) by at least quietWindow — i.e. there's a real
//     silent gap separating the prior batch from the current resurgence.
//   - none: otherwise.
//
// RESURFACED rejects "this group has fired continuously for weeks" because
// in that case priorEventAt sits right next to LastSeen, so the gap test
// fails. That's the whole point — we want regressions, not background noise.
func ClassifyRegression(g ErrorGroup, now time.Time, quietWindow time.Duration, priorEventAt time.Time) GroupRegression {
	const newWindow = 7 * 24 * time.Hour
	if g.FirstSeen.After(now.Add(-newWindow)) {
		return RegressionNew
	}
	if !g.LastSeen.After(now.Add(-quietWindow)) {
		return RegressionNone
	}
	cutoff := now.Add(-quietWindow)
	// priorEventAt zero means "no events older than the cutoff" — which on a
	// group with first_seen > 7d ago should be impossible unless retention
	// pruned them. Treat that as "we can't say there's a gap."
	if priorEventAt.IsZero() {
		return RegressionNone
	}
	if cutoff.Sub(priorEventAt) >= quietWindow {
		return RegressionResurfaced
	}
	return RegressionNone
}

// ErrorGroupQuery is the filter passed to ErrorStore.ListErrorGroups.
type ErrorGroupQuery struct {
	OrgID     OrgID
	ProjectID *ProjectID
	Status    string // "" = all
	Search    string // free-text against title; empty = no filter
	// Source narrows by platform: "browser" is platform = 'javascript',
	// "server" is everything else, "" is no filter.
	Source string
	Since  *time.Time
	Until  *time.Time
	// SnoozeFilter selects how snoozed_until interacts with the result set:
	//   "active"  → snoozed_until IS NULL OR snoozed_until < now  (default open list)
	//   "snoozed" → snoozed_until IS NOT NULL AND snoozed_until >= now
	//   ""        → no filter (used by /api routes and "any" status)
	// AsOf provides "now" so the handler can stub it in tests.
	SnoozeFilter string
	AsOf         *time.Time
	Limit        int
	Offset       int
}

// ErrorEventQuery is the filter passed to ErrorStore.ListErrorEvents.
type ErrorEventQuery struct {
	OrgID     OrgID
	ProjectID ProjectID
	GroupKey  string
	Since     *time.Time
	Until     *time.Time
	Limit     int
	Offset    int
}

// RequestContext mirrors Sentry's "request" interface. Only the fields we
// actually surface in the UI are typed; everything else stays in Extra.
type RequestContext struct {
	URL         string            `json:"url,omitempty"`
	Method      string            `json:"method,omitempty"`
	QueryString string            `json:"query_string,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Cookies     string            `json:"cookies,omitempty"`
	Data        any               `json:"data,omitempty"`
}

// UserContext mirrors Sentry's "user" interface.
type UserContext struct {
	ID        string `json:"id,omitempty"`
	Email     string `json:"email,omitempty"`
	Username  string `json:"username,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
}

// Breadcrumb mirrors a single Sentry breadcrumb.
type Breadcrumb struct {
	Timestamp time.Time      `json:"timestamp"`
	Type      string         `json:"type"`
	Category  string         `json:"category"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Data      map[string]any `json:"data,omitempty"`
}
