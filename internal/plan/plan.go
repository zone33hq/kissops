// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package plan centralises per-tier gating decisions. Adding a new feature
// gate should mean adding one Can* function here, not scattering string
// comparisons across handlers.
//
// Plans limit the hosted service, never the self-hosted product: every gate
// grants self_hosted the maximum (TestSelfHostedGetsEverything).
//
// Recording policy: state changes are ALWAYS recorded to alert_timeline
// regardless of plan. Gating only affects visibility/export and the list-view
// retention filter. This avoids creating a compliance gap when a customer
// upgrades and asks "what happened last Tuesday?".
package plan

import (
	"encoding/json"
	"net/http"

	"github.com/zone33hq/kissops/internal/domain"
)

// Plan tier constants. Mirror the strings used in orgs.plan.
const (
	TierSelfHosted = "self_hosted"
	TierStarter    = "saas_starter"
	TierPro        = "saas_pro"
	TierAgency     = "saas_agency" // gates SMS + voice notification channels
)

// IsPro reports whether an org is on the pro tier. Self-hosted orgs are
// treated as Pro: they get every feature because they run their own infra.
func IsPro(o *domain.Org) bool {
	if o == nil {
		return false
	}
	return o.Plan == TierPro || o.Plan == TierSelfHosted
}

// CanSeeFullTimeline gates visibility of the collaboration entries of
// alert_timeline (assignment, comments, link changes). Starter sees the
// lifecycle (fired/acked/resolved) and the notification log.
func CanSeeFullTimeline(o *domain.Org) bool { return IsPro(o) }

// CanComment gates the comment textbox + POST endpoint on the detail page.
func CanComment(o *domain.Org) bool { return IsPro(o) }

// CanBulkAction gates the multi-select toolbar (bulk ack/resolve/assign).
func CanBulkAction(o *domain.Org) bool { return IsPro(o) }

// CanManagedTelco gates KissOPS-managed SMS and Voice notification channels.
// These hit OVH / 46elks accounts owned by KissOPS, so we only enable them on
// tiers where the customer has paid for the per-message quota — or on self-
// hosted where the operator paid OVH/46elks directly via env vars.
func CanManagedTelco(o *domain.Org) bool {
	if o == nil {
		return false
	}
	return o.Plan == TierSelfHosted || o.Plan == TierAgency
}

// CanArchive gates the tiering worker, the settings page and archive search.
// Every paid tier except Starter archives to the managed bucket on SaaS;
// self-hosted always can. The tier-to-pricing-page mapping must be checked
// against the published pricing before SaaS ships.
func CanArchive(o *domain.Org) bool {
	if o == nil {
		return false
	}
	return o.Plan == TierSelfHosted || o.Plan == TierPro || o.Plan == TierAgency
}

// CanBYOB gates the destination panel: pointing the archive at a bucket the
// customer owns. Pro archives to the managed bucket only.
func CanBYOB(o *domain.Org) bool {
	if o == nil {
		return false
	}
	return o.Plan == TierSelfHosted || o.Plan == TierAgency
}

// MaxHistoryDays returns the list-view age filter window in days. 0 means
// no filter. Detail-page access is NEVER age-gated — direct links from Slack
// or email must always resolve, even for starter users.
func MaxHistoryDays(o *domain.Org) int {
	if IsPro(o) {
		return 0
	}
	return 7
}

// VisibleTimelineKinds returns the entry kinds a given plan tier should see
// on the detail page. Empty slice means "all kinds" (the store will return
// everything).
func VisibleTimelineKinds(o *domain.Org) []string {
	if CanSeeFullTimeline(o) {
		return nil
	}
	return []string{
		domain.TimelineKindFired,
		domain.TimelineKindAcked,
		domain.TimelineKindResolved,
		// "Did the page go out" is the product's basic promise, not a Pro
		// collaboration feature.
		domain.TimelineKindNotified,
		domain.TimelineKindNotifyFailed,
		domain.TimelineKindStageSkipped,
	}
}

// WriteUpgradeRequired sends the 403 response for a plan-gated action. HTMX
// requests get an HTML partial that swaps into the action area; other clients
// (curl, future JSON API consumers) get a structured JSON body.
func WriteUpgradeRequired(w http.ResponseWriter, r *http.Request, feature string) {
	w.WriteHeader(http.StatusForbidden)
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<div class="text-xs text-amber-300">Upgrade to Pro to use ` +
			htmlEscape(feature) + `. <a class="underline" href="/projects">Manage plan</a></div>`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   "plan_required",
		"upgrade": TierPro,
		"feature": feature,
	})
}

// htmlEscape avoids pulling in html/template just for one inline string.
func htmlEscape(s string) string {
	repl := map[rune]string{
		'<': "&lt;", '>': "&gt;", '&': "&amp;", '"': "&quot;", '\'': "&#39;",
	}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if rep, ok := repl[r]; ok {
			out = append(out, []rune(rep)...)
		} else {
			out = append(out, r)
		}
	}
	return string(out)
}
